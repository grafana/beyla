package discover

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// identity_criteria.go is the state manager and reconciliation controller for identity-based discovery.
// It sits between process identity collection and OBI’s instrumentation matcher

// identity_process.go            -> identity_criteria.go            -> identity_rules.go                        -> OBI matcher
// (Resolved process identities)     (Track changes and reconcile)      (Convert identity rules to PID rules)

type identityCriteria struct {
	rules         ruleSet
	configUpdates *services.CriteriaUpdates
	matcher       *services.CriteriaUpdates
	enabled       atomic.Bool
	processes     map[app.PID]processIdentity
	changed       map[app.PID]bool
}

func newIdentityCriteria(rules ruleSet, updates, matcher *services.CriteriaUpdates) *identityCriteria {
	c := &identityCriteria{
		rules: rules, configUpdates: updates, matcher: matcher,
		processes: map[app.PID]processIdentity{}, changed: map[app.PID]bool{},
	}
	c.enabled.Store(rules.usesIdentity())

	return c
}

func (c *identityCriteria) run(events *msg.Queue[exec.ProcessEvent], interval time.Duration) swarm.InstanceFunc {
	in := events.Subscribe()
	return swarm.DirectInstance(func(ctx context.Context) {
		var requests <-chan services.CriteriaUpdate

		if c.configUpdates != nil {
			requests = c.configUpdates.Requests()
			defer c.configUpdates.Stop()
		}

		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-in:
				if !ok {
					return
				}
				c.observe(ev)
			case update := <-requests:
				// Validate operator edits with the normal retained-service checks.
				// Only a change of observed identity can initiate a reattach.
				rules := ruleSet{include: update.Include, exclude: update.Exclude}
				// A file edit can newly select any previously observed PID.
				for pid := range c.processes {
					c.changed[pid] = true
				}

				c.discardStale()
				next := rules.resolve(c.processes)
				err := c.matcher.ReplaceWithSampler(update.Context, next.include, next.exclude, update.SamplerConfig)
				if err == nil {
					c.rules = rules
					c.enabled.Store(rules.usesIdentity())
					clear(c.changed)
				}

				c.configUpdates.Complete(update, err)
			case <-tick.C:
				if len(c.changed) != 0 {
					if err := c.reconcile(ctx); err != nil {
						slog.Debug("retrying service identity selection", "error", err)
					} else {
						clear(c.changed)
					}
				}
			}
		}
	})
}

func (c *identityCriteria) observe(ev exec.ProcessEvent) bool {
	fi := ev.File
	pid := fi.Pid()
	previous, exists := c.processes[pid]
	if ev.Type == exec.ProcessEventTerminated {
		// The cloud decorator can deliver many updates for the same lifetime.
		if exists && previous.file == fi {
			delete(c.processes, pid)
			c.changed[pid] = true
			return true
		}

		return false
	}
	if !sameExecutable(fi) {
		return false
	}

	uid := fi.ServiceAttrs().UID
	id := processIdentity{name: uid.Name, namespace: uid.Namespace, file: fi}
	if id == previous {
		return false
	}

	c.processes[pid] = id
	c.changed[pid] = true
	return true
}

func (c *identityCriteria) discardStale() {
	for pid := range c.changed {
		if id, ok := c.processes[pid]; ok && !sameExecutable(id.file) {
			delete(c.processes, pid)
		}
	}
}

func (c *identityCriteria) reconcile(ctx context.Context) error {
	c.discardStale()
	next := c.rules.resolve(c.processes)
	include, exclude := c.matcher.Current()
	if reflect.DeepEqual(ruleSet{include, exclude}, next) {
		return nil
	}

	// Rejected updates are atomic. OBI reports the first retained PID whose
	// fixed settings would change. Hold only those PIDs, then re-admit them.
	// Let the matcher determine which workers actually inherit changed rules.
	var held []uint32
	var staged bool
	err := c.matcher.Replace(ctx, next.include, next.exclude)
	for err != nil && ctx.Err() == nil {
		var pid uint32
		// OBI currently exposes this conflict only in the error message.
		if _, parseErr := fmt.Sscanf(err.Error(), "service settings would change for PID %d;", &pid); parseErr != nil || pid == 0 || slices.Contains(held, pid) {
			break
		}

		held = append(held, pid)
		excluded := append(slices.Clone(next.exclude), &services.GlobAttributes{PIDs: slices.Clone(held)})
		if err = c.matcher.Replace(ctx, next.include, excluded); err == nil {
			staged = true
			err = c.matcher.Replace(ctx, next.include, next.exclude)
		}
	}

	if err != nil && staged {
		return errors.Join(err, c.matcher.Replace(ctx, include, exclude))
	}

	return err
}
