// Package survey implements the process lifecycle shared by the survey exporters.
package survey

import (
	"container/list"
	"context"
	"slices"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

const (
	StateLabel = "survey_state"

	present             = "present"
	recentlyAbsent      = "recently_absent"
	maxAbsentServices   = 10000
	maxAbsentPerService = 3
)

type identity struct {
	uid       svc.UID
	podUID    string
	container string
}

// Keep only survey label inputs across events. ServiceAttrs already clones
// metadata. Retaining the whole service would also pin unrelated environment
// variables, samplers and route matchers until expiry.
type seriesAttrs struct {
	uid                            svc.UID
	language                       svc.InstrumentableType
	metadata                       map[attr.Name]string
	host, runtimeID, resourceAttrs string
}

const resourceEnv = "OTEL_RESOURCE_ATTRIBUTES"

func snapshot(a svc.Attrs) seriesAttrs {
	return seriesAttrs{
		uid: a.UID, language: a.SDKLanguage, metadata: a.Metadata,
		host: a.HostName, runtimeID: a.RuntimeContainerID, resourceAttrs: a.EnvVars[resourceEnv],
	}
}

func (a *seriesAttrs) serviceAttrs() *svc.Attrs {
	out := &svc.Attrs{UID: a.uid, SDKLanguage: a.language, Metadata: a.metadata,
		HostName: a.host, RuntimeContainerID: a.runtimeID}
	if a.resourceAttrs != "" {
		out.EnvVars = map[string]string{resourceEnv: a.resourceAttrs}
	}
	return out
}

type service struct {
	attrs    seriesAttrs
	pids     map[app.PID]struct{}
	deadline time.Time
	retained *list.Element
}

type lifecycle struct {
	retention       time.Duration
	pids            map[app.PID]identity
	services        map[identity]*service
	absent          list.List // Oldest absence first. Only entries with no live PIDs.
	absentByService map[svc.ServiceNameNamespace][]*list.Element
	set             func(*svc.Attrs, string)
	remove          func(*svc.Attrs, string)
}

// Run consumes process events and publishes the current series until the pipeline stops.
// It serializes process events and expiry so an old deadline cannot remove a restarted series.
func Run(ctx context.Context, events <-chan exec.ProcessEvent, retention time.Duration, set, remove func(*svc.Attrs, string)) {
	state := lifecycle{
		retention: retention,
		pids:      map[app.PID]identity{},
		services:  map[identity]*service{},
		set:       set,
		remove:    remove,
	}
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()

	for {
		var expiry <-chan time.Time
		if oldest := state.absent.Front(); oldest != nil {
			timer.Reset(time.Until(state.services[oldest.Value.(identity)].deadline))
			expiry = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			state.onEvent(event, time.Now())
		case <-expiry:
			state.expire(time.Now())
		}
		timer.Stop()
	}
}

func (s *lifecycle) onEvent(event exec.ProcessEvent, now time.Time) {
	pid := event.File.Pid()
	oldID, tracked := s.pids[pid]
	switch event.Type {
	case exec.ProcessEventCreated:
		attrs := event.File.ServiceAttrs()
		// Kubernetes service.instance.id is based on the pod name. Include the
		// informer identity so a replacement pod with the same name can't
		// revive the previous pod's series.
		id := identity{
			uid:       attrs.UID,
			podUID:    attrs.Metadata[attr.K8sPodUID],
			container: attrs.Metadata[attr.K8sContainerName],
		}
		entry := s.services[id]
		switch {
		case entry == nil:
			entry = &service{pids: map[app.PID]struct{}{}}
			s.services[id] = entry
		case entry.retained != nil:
			s.remove(entry.attrs.serviceAttrs(), recentlyAbsent)
			s.unlinkAbsent(entry.retained)
			entry.retained = nil
			entry.pids = map[app.PID]struct{}{}
		default:
			s.remove(entry.attrs.serviceAttrs(), present)
		}
		if tracked && oldID != id {
			s.replaceIdentity(pid, oldID, id, entry, now)
		}
		entry.pids[pid] = struct{}{}
		entry.attrs = snapshot(attrs)
		s.pids[pid] = id
		s.set(entry.attrs.serviceAttrs(), present)
	case exec.ProcessEventTerminated:
		if tracked {
			s.onDeparture(pid, oldID, now)
		}
	}
}

func (s *lifecycle) replaceIdentity(pid app.PID, oldID, id identity, entry *service, now time.Time) {
	podChanged := oldID.podUID != "" && id.podUID != "" && oldID.podUID != id.podUID
	containerChanged := oldID.podUID != "" && oldID.podUID == id.podUID &&
		oldID.container != "" && id.container != "" && oldID.container != id.container
	if podChanged || containerChanged {
		// PID reuse leaves peers enrolled and starts retention for the last PID.
		s.onDeparture(pid, oldID, now)
		return
	}
	// Enrichment replaces the entire PID group without retaining stale metadata.
	old := s.services[oldID]
	for oldPID := range old.pids {
		s.pids[oldPID] = id
		entry.pids[oldPID] = struct{}{}
	}
	s.remove(old.attrs.serviceAttrs(), present)
	delete(s.services, oldID)
}

func (s *lifecycle) onDeparture(pid app.PID, id identity, now time.Time) {
	entry := s.services[id]
	delete(s.pids, pid)
	delete(entry.pids, pid)
	if len(entry.pids) != 0 {
		return
	}
	s.remove(entry.attrs.serviceAttrs(), present)
	if s.retention <= 0 {
		delete(s.services, id)
		return
	}
	if s.absentByService == nil {
		s.absentByService = make(map[svc.ServiceNameNamespace][]*list.Element)
	}
	group := id.uid.NameNamespace()
	if instances := s.absentByService[group]; len(instances) == maxAbsentPerService {
		s.removeAbsent(instances[0])
	}
	if s.absent.Len() == maxAbsentServices {
		s.removeAbsent(s.absent.Front())
	}
	entry.pids = nil
	entry.deadline = now.Add(s.retention)
	entry.retained = s.absent.PushBack(id)
	s.absentByService[group] = append(s.absentByService[group], entry.retained)
	s.set(entry.attrs.serviceAttrs(), recentlyAbsent)
}

func (s *lifecycle) expire(now time.Time) {
	for oldest := s.absent.Front(); oldest != nil; oldest = s.absent.Front() {
		if s.services[oldest.Value.(identity)].deadline.After(now) {
			return
		}
		s.removeAbsent(oldest)
	}
}

func (s *lifecycle) removeAbsent(element *list.Element) {
	id := element.Value.(identity)
	s.remove(s.services[id].attrs.serviceAttrs(), recentlyAbsent)
	delete(s.services, id)
	s.unlinkAbsent(element)
}

func (s *lifecycle) unlinkAbsent(element *list.Element) {
	id := element.Value.(identity)
	group := id.uid.NameNamespace()
	instances := slices.DeleteFunc(s.absentByService[group], func(instance *list.Element) bool {
		return instance == element
	})
	if len(instances) == 0 {
		delete(s.absentByService, group)
	} else {
		s.absentByService[group] = instances
	}
	s.absent.Remove(element)
}
