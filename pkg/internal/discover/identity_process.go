package discover

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/docker"
	"go.opentelemetry.io/obi/pkg/ebpf"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/transform"

	msg2 "github.com/grafana/beyla/v3/pkg/internal/helpers/msg"
)

// This is the process monitoring and identity resolution pipeline. It answers
// "which processes currently exist, and what are right now their resolved service.name and service.namespace?".

// connectServiceIdentity builds the pipeline
func (pf *ProcessFinder) connectServiceIdentity(ctx context.Context, swi *swarm.Instancer, c *identityCriteria, processes *msg.Queue[[]surveyMatch]) error {
	cfg := pf.cfg.AsOBI()
	interval := cfg.Discovery.PollInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}

	candidates := msg2.QueueFromConfig[[]surveyMatch](cfg, "identityCandidates")
	swi.Add(identityProcessWatcher(c.enabled.Load, interval, cfg.Discovery.MinProcessAge, processes, candidates))
	resolved := msg2.QueueFromConfig[exec.ProcessEvent](cfg, "resolvedServiceIdentity")
	swi.Add(c.run(resolved, interval))

	if provider := pf.ctxInfo.K8sInformer; provider.IsKubeEnabled() {
		pods, err := provider.Get(ctx)
		if err != nil {
			return fmt.Errorf("getting Kubernetes metadata for service identity: %w", err)
		}
		swi.Add(kubernetesIdentityEvents(pods, interval, candidates, resolved))
		return nil
	}

	// Each typed candidate owns an open ELF until identityProcessEvents reads
	// it. Apply backpressure independently of the telemetry buffer size.
	typed := msg2.QueueFromConfig[[]obiDiscover.Event[ebpf.Instrumentable]](cfg, "identityExecutables", msg.ChannelBufferLen(0))
	typerCfg := *cfg

	// Language and deployment identity do not need Go probe offsets.
	typerCfg.Discovery.SkipGoSpecificTracers = true
	swi.Add(obiDiscover.ExecTyperProvider(&typerCfg, pf.ctxInfo.Metrics, pf.ctxInfo.K8sInformer, candidates, typed))

	withContext := msg2.QueueFromConfig[[]obiDiscover.Event[ebpf.Instrumentable]](cfg, "identityProcessContext", msg.ChannelBufferLen(0))
	// A zero interval reads OTEL_CTX once when the candidate becomes eligible, before naming defaults.
	swi.Add(obiDiscover.ProcessContextDecoratorProvider(0, typed, withContext))

	base := msg2.QueueFromConfig[exec.ProcessEvent](cfg, "identityBeforeCloud")
	containers := identityDockerStore{identityDocker: pf.ctxInfo.DockerMetadata, procRoot: procfs.DefaultMountPoint}
	retryContainerID := cfg.NameResolver != nil && slices.Contains(cfg.NameResolver.Sources, transform.SourceECS)
	detector := metadata.NewProcessResourceDetectorWithConfig(&cfg.Discovery)
	swi.Add(identityProcessEvents(containers, retryContainerID, interval, detector, withContext, base))
	swi.Add(transform.CloudProcessEventDecoratorProviderWithConfig(pf.ctxInfo, cfg.NameResolver, base, resolved))

	return nil
}

func sameExecutable(fi *exec.FileInfo) bool {
	start, err := processStartTime(fi.Pid())
	if err != nil || start != fi.StartTime() {
		return false
	}
	dev, ino, err := obiDiscover.FindINodeForPID(fi.Pid())
	return err == nil && dev == fi.Dev() && ino == fi.Ino()
}

// OBI's matcher reports one creation and deletion per executable lifetime. Keep
// its process information so an identity rule enabled by a reload can replay it.
func identityProcessWatcher(enabled func() bool, interval, minAge time.Duration, processes, out *msg.Queue[[]surveyMatch]) swarm.InstanceFunc {
	in := processes.Subscribe()
	return swarm.DirectInstance(func(ctx context.Context) {
		defer out.Close()
		tick := time.NewTicker(interval)
		defer tick.Stop()

		i := newIdentityProcessInventory(minAge)
		for {
			var batch []surveyMatch
			select {
			case <-ctx.Done():
				return
			case events, ok := <-in:
				if !ok {
					return
				}
				batch = events
			case <-tick.C:
			}

			changes := i.update(enabled(), batch)
			// The typer opens each executable in a batch before returning it.
			for part := range slices.Chunk(changes, 32) {
				out.SendCtx(ctx, part)
			}
		}
	})
}

type identityProcessInventory struct {
	admitted   map[app.PID]*services.ProcessInfo
	pending    map[app.PID]*services.ProcessInfo // waiting for selection to be enabled or the minimum age
	minAge     time.Duration
	processAge func(app.PID) time.Duration
}

func newIdentityProcessInventory(minAge time.Duration) *identityProcessInventory {
	return &identityProcessInventory{
		admitted:   map[app.PID]*services.ProcessInfo{},
		pending:    map[app.PID]*services.ProcessInfo{},
		minAge:     minAge,
		processAge: obiDiscover.ProcessAgeFunc(),
	}
}

func (i *identityProcessInventory) update(active bool, batch []surveyMatch) []surveyMatch {
	var changes []surveyMatch
	for _, ev := range batch {
		process := ev.Obj.Process
		pid := process.Pid
		switch ev.Type {
		case obiDiscover.EventCreated:
			if i.admitted[pid] == nil {
				i.pending[pid] = process
			}
		case obiDiscover.EventDeleted:
			if admitted := i.admitted[pid]; admitted != nil {
				changes = append(changes, identityEvent(obiDiscover.EventDeleted, admitted))
			}
			delete(i.admitted, pid)
			delete(i.pending, pid)
		}
	}

	if !active {
		for pid, process := range i.admitted {
			changes = append(changes, identityEvent(obiDiscover.EventDeleted, process))
			i.pending[pid] = process
		}

		clear(i.admitted)

		return changes
	}

	for pid, process := range i.pending {
		if i.minAge <= 0 || i.processAge(pid) >= i.minAge {
			delete(i.pending, pid)
			i.admitted[pid] = process
			changes = append(changes, identityEvent(obiDiscover.EventCreated, process))
		}
	}

	return changes
}

func identityEvent(kind obiDiscover.WatchEventType, process *services.ProcessInfo) surveyMatch {
	return surveyMatch{Type: kind, Obj: obiDiscover.ProcessMatch{Process: process}}
}

type identityCandidate struct {
	base, published *exec.FileInfo
	lastUID         svc.UID
	lastContainerID string
	container       *docker.ContainerMeta
}

type identityDocker interface {
	IsEnabled(context.Context) bool
	ContainerInfo(context.Context, app.PID) (docker.ContainerMeta, bool)
	InvalidatePID(app.PID)
}

// OBI's Docker lookup extracts a full, 64-hex-digit container ID from the PID's cgroups.
// Skip the namespace lookup and full cgroup parsing for ordinary host processes.
var possibleDockerID = regexp.MustCompile(`[[:xdigit:]]{64}`)

type identityDockerStore struct {
	identityDocker
	procRoot string
}

func (s identityDockerStore) ContainerInfo(ctx context.Context, pid app.PID) (docker.ContainerMeta, bool) {
	groups, err := os.ReadFile(fmt.Sprintf("%s/%d/cgroup", s.procRoot, pid))
	if err == nil && !possibleDockerID.Match(groups) {
		return docker.ContainerMeta{}, false
	}

	return s.identityDocker.ContainerInfo(ctx, pid)
}

// identityProcessEvents maintains an identityCandidate for each running process.
// On every polling interval, it attempts to publish updated identity information.
// This handles metadata that arrives after process startup.
func identityProcessEvents(store identityDocker, retryContainerID bool, interval time.Duration, detector *metadata.ProcessResourceDetector, input *msg.Queue[[]obiDiscover.Event[ebpf.Instrumentable]], output *msg.Queue[exec.ProcessEvent]) swarm.InstanceFunc {
	in := input.Subscribe()

	return swarm.DirectInstance(func(ctx context.Context) {
		defer output.Close()

		tick := time.NewTicker(interval)
		defer tick.Stop()

		candidates := identityCandidates{}
		dockerStore := sync.OnceValue(func() identityDocker {
			if store != nil && store.IsEnabled(ctx) {
				return store
			}
			return nil
		})

		emit := func(c *identityCandidate) {
			if file := c.decorate(ctx, dockerStore(), retryContainerID); file != nil {
				output.SendCtx(ctx, exec.ProcessEvent{Type: exec.ProcessEventCreated, File: file})
			}
		}

		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				for _, c := range candidates {
					emit(c)
				}
			case batch, ok := <-in:
				if !ok {
					return
				}
				for i := range batch {
					ev := &batch[i]
					fi := ev.Obj.FileInfo
					if ev.Type == obiDiscover.EventDeleted {
						candidates.terminate(ctx, fi, dockerStore(), output)
						continue
					}

					c := newIdentityCandidate(detector, &ev.Obj)
					candidates[fi.Pid()] = c
					emit(c)
				}
			}
		}
	})
}

type identityCandidates map[app.PID]*identityCandidate

func (candidates identityCandidates) terminate(ctx context.Context, fi *exec.FileInfo, store identityDocker, out *msg.Queue[exec.ProcessEvent]) {
	c := candidates[fi.Pid()]
	if c == nil || c.base != fi {
		return
	}
	out.SendCtx(ctx, exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: c.published})
	if store != nil {
		store.InvalidatePID(fi.Pid())
	}
	delete(candidates, fi.Pid())
}

func newIdentityCandidate(detector *metadata.ProcessResourceDetector, process *ebpf.Instrumentable) *identityCandidate {
	fi := process.FileInfo
	detector.ResolveMetadata(process.Type, fi)
	if source := fi.RuntimeMetricServiceSource(); source != nil && source != fi {
		// Python workers can get their deployment identity from the master.
		detector.ResolveMetadata(process.Type, source)
		parent, self := source.ServiceAttrs(), fi.ServiceAttrs()

		if parent.UID.Name != "" && (self.UID.Name == "" || self.AutoName() && !parent.AutoName()) {
			if parent.AutoName() {
				fi.SetAutoServiceName(parent.UID.Name)
			} else {
				fi.SetExplicitServiceName(parent.UID.Name)
			}
		}
	}

	process.CopyToServiceAttributes()
	if elf := fi.ELF(); elf != nil {
		_ = elf.Close()
	}

	return &identityCandidate{base: fi}
}

func (c *identityCandidate) decorate(ctx context.Context, store identityDocker, retryContainerID bool) *exec.FileInfo {
	fi := c.base
	// Read only synchronized value fields from the shallow snapshot. Copying
	// every candidate's environment on each discovery tick is unnecessary.
	snapshot := fi.UnsafeServiceAttrs()

	newContainer := c.lookupContainer(ctx, store, snapshot.AutoName() || snapshot.AutoNamespace())
	if c.published != nil && !newContainer && c.lastUID == snapshot.UID && c.lastContainerID == snapshot.RuntimeContainerID {
		if retryContainerID && snapshot.AutoName() && c.published.ServiceAttrs().RuntimeContainerID == "" {
			return c.published // Retry cgroup lookup with the cloud decorator's saved fallback.
		}
		return nil
	}

	c.lastUID, c.lastContainerID = snapshot.UID, snapshot.RuntimeContainerID
	attrs := svc.Attrs{UID: snapshot.UID, RuntimeContainerID: snapshot.RuntimeContainerID}
	if snapshot.AutoName() {
		attrs.SetAutoName()
	}

	if snapshot.AutoNamespace() {
		attrs.SetAutoNamespace()
	}

	if c.container != nil {
		c.container.DecorateService(&attrs)
		attrs.RuntimeContainerID = string(c.container.FullID)
	}

	// The cloud decorator saves each FileInfo's initial name for removal.
	// Give it a fresh fallback when the process or container identity changes.
	c.published = exec.New(exec.Init{Pid: fi.Pid(), Ppid: fi.Ppid(), StartTime: fi.StartTime(), Dev: fi.Dev(), Ino: fi.Ino(), Service: attrs})
	return c.published
}

func (c *identityCandidate) lookupContainer(ctx context.Context, store identityDocker, automatic bool) bool {
	if !automatic || store == nil || c.container != nil {
		return false
	}

	ci, ok := store.ContainerInfo(ctx, c.base.Pid())
	if ok {
		c.container = &ci
	}

	return ok
}
