package discover

import (
	"context"
	"fmt"
	"log/slog"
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
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/transform"

	msg2 "github.com/grafana/beyla/v3/pkg/internal/helpers/msg"
)

// This is the process monitoring and identity resolution pipeline. It answers
// "which processes currently exist, and what are right now their resolved service.name and service.namespace?".

// connectServiceIdentity builds the pipeline
func (pf *ProcessFinder) connectServiceIdentity(ctx context.Context, swi *swarm.Instancer, c *identityCriteria) error {
	cfg := pf.cfg.AsOBI()
	var pods *kube.Store
	var containers identityDocker = pf.ctxInfo.DockerMetadata

	if provider := pf.ctxInfo.K8sInformer; provider.IsKubeEnabled() {
		store, err := provider.Get(ctx)
		if err != nil {
			return fmt.Errorf("getting Kubernetes metadata for service identity: %w", err)
		}
		pods, containers = store, nil
	}

	interval := cfg.Discovery.PollInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}

	candidates := msg2.QueueFromConfig[[]surveyMatch](cfg, "identityCandidates")
	swi.Add(identityProcessWatcher(c.enabled.Load, interval, cfg.Discovery.MinProcessAge, candidates))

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
	retryContainerID := cfg.NameResolver != nil && slices.Contains(cfg.NameResolver.Sources, transform.SourceECS)
	swi.Add(identityProcessEvents(containers, pods, retryContainerID, interval, withContext, base))

	resolved := msg2.QueueFromConfig[exec.ProcessEvent](cfg, "identityAfterCloud")
	swi.Add(transform.CloudProcessEventDecoratorProviderWithConfig(pf.ctxInfo, cfg.NameResolver, base, resolved))
	swi.Add(c.run(resolved, interval))

	return nil
}

type processGeneration struct {
	start, dev, ino uint64
}

func sameExecutable(fi *exec.FileInfo) bool {
	start, err := processStartTime(fi.Pid())
	if err != nil || start != fi.StartTime() {
		return false
	}

	dev, ino, err := obiDiscover.FindINodeForPID(fi.Pid())
	return err == nil && dev == fi.Dev() && ino == fi.Ino()
}

// Keep an independent inventory: an unselected PID can acquire a matching
// identity without ever opening a socket or emitting an instrumentation event.
// This independent scan is important because normal discovery may only notice processes after they open a socket or otherwise become instrumentation candidates. A process could instead:
//   - Start without opening a socket.
//   - Later acquire service.name=payment through metadata.
//   - Begin matching service_name: payment.
//
// Without this scanner, Beyla might never reconsider that process.
func identityProcessWatcher(enabled func() bool, interval, minAge time.Duration, out *msg.Queue[[]surveyMatch]) swarm.InstanceFunc {
	return swarm.DirectInstance(func(ctx context.Context) {
		defer out.Close()

		tick := time.NewTicker(interval)
		defer tick.Stop()

		seen := map[app.PID]processGeneration{}
		oldEnough := minimumAgeFilter(minAge, obiDiscover.ProcessAgeFunc())
		for {
			active := enabled()
			if active || len(seen) != 0 {
				var procs procfs.Procs
				var err error
				if active {
					procs, err = procfs.AllProcs()
				}

				if err == nil {
					next, events := identityProcessChanges(procs, seen, oldEnough)
					seen = next

					// The typer opens each executable in a batch before returning it.
					for batch := range slices.Chunk(events, 32) {
						out.SendCtx(ctx, batch)
					}
				} else {
					slog.Debug("listing service identity candidates", "error", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	})
}

func minimumAgeFilter(minAge time.Duration, age func(app.PID) time.Duration) func(app.PID) bool {
	return func(pid app.PID) bool { return minAge <= 0 || age(pid) >= minAge }
}

// identityProcessChanges compares the current processes with the previous scan and emits:
//   - Created when a new process reaches the minimum age.
//   - Deleted for a terminated process.
//   - Deleted for a replaced process, followed by Created once its replacement is eligible.
//
// This prevents stale metadata for an old process from being applied to a new process that reused its PID.
func identityProcessChanges(procs procfs.Procs, seen map[app.PID]processGeneration, oldEnough func(app.PID) bool) (map[app.PID]processGeneration, []surveyMatch) {
	next := make(map[app.PID]processGeneration, len(procs))
	var changes []surveyMatch
	for _, proc := range procs {
		pid := app.PID(proc.PID)
		stat, err := proc.Stat()
		if err != nil {
			continue
		}

		dev, ino, err := obiDiscover.FindINodeForPID(pid)
		if err != nil {
			continue
		}

		gen := processGeneration{start: stat.Starttime, dev: dev, ino: ino}
		previous, found := seen[pid]
		if found && previous == gen {
			next[pid] = gen
			continue
		}

		if !oldEnough(pid) {
			continue
		}

		path, err := proc.Executable()
		if err != nil || path == "" {
			continue
		}

		next[pid] = gen
		match := obiDiscover.ProcessMatch{Process: &services.ProcessInfo{Pid: pid, PPid: app.PID(stat.PPID), ExePath: path}}
		if found {
			changes = append(changes, surveyMatch{Type: obiDiscover.EventDeleted, Obj: match})
		}

		changes = append(changes, surveyMatch{Type: obiDiscover.EventCreated, Obj: match})
	}

	for pid := range seen {
		if _, found := next[pid]; !found {
			match := obiDiscover.ProcessMatch{Process: &services.ProcessInfo{Pid: pid}}
			changes = append(changes, surveyMatch{Type: obiDiscover.EventDeleted, Obj: match})
		}
	}

	return next, changes
}

type identityCandidate struct {
	base, published *exec.FileInfo
	lastUID         svc.UID
	lastContainerID string
	container       *docker.ContainerMeta
	pod             *informer.ObjectMeta
	podIdentity     svc.ServiceNameNamespace
}

type identityDocker interface {
	IsEnabled(context.Context) bool
	ContainerInfo(context.Context, app.PID) (docker.ContainerMeta, bool)
	InvalidatePID(app.PID)
}

// identityProcessEvents maintains an identityCandidate for each running process.
// On every polling interval, it attempts to publish updated identity information.
// This handles metadata that arrives after process startup.
func identityProcessEvents(store identityDocker, pods *kube.Store, retryContainerID bool, interval time.Duration, input *msg.Queue[[]obiDiscover.Event[ebpf.Instrumentable]], output *msg.Queue[exec.ProcessEvent]) swarm.InstanceFunc {
	in := input.Subscribe()
	detector := metadata.NewProcessResourceDetector()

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
			if file := c.decorate(ctx, dockerStore(), pods, retryContainerID); file != nil {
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

func (c *identityCandidate) decorate(ctx context.Context, store identityDocker, pods *kube.Store, retryContainerID bool) *exec.FileInfo {
	fi := c.base
	// Read only synchronized value fields from the shallow snapshot. Copying
	// every candidate's environment on each discovery tick is unnecessary.
	snapshot := fi.UnsafeServiceAttrs()
	c.applyPodIdentity(pods, &snapshot)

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

func (c *identityCandidate) applyPodIdentity(store *kube.Store, attrs *svc.Attrs) {
	if store == nil || (!attrs.AutoName() && attrs.UID.Namespace != "" && !attrs.AutoNamespace()) {
		return
	}

	// The telemetry pipeline registers selected PIDs with the store after
	// matching. The cgroup identifies the exact container even before selection
	// and when sidecars share a PID namespace.
	if attrs.RuntimeContainerID == "" {
		info, err := kube.InfoForPID(c.base.Pid())
		if err != nil {
			return
		}
		attrs.RuntimeContainerID = info.ContainerID
		c.base.SetRuntimeContainerID(info.ContainerID)
	}

	if !c.refreshPodIdentity(store, attrs.RuntimeContainerID) {
		return
	}

	// Keep explicit process attributes, as OBI's Kubernetes decorator does.
	if attrs.AutoName() {
		attrs.UID.Name = c.podIdentity.Name
	}

	if attrs.UID.Namespace == "" || attrs.AutoNamespace() {
		attrs.UID.Namespace = c.podIdentity.Namespace
	}
}

func (c *identityCandidate) refreshPodIdentity(store *kube.Store, containerID string) bool {
	pod := store.PodByContainerID(containerID)
	if pod == nil {
		c.pod = nil
		return false
	}

	// Store updates replace the pod snapshot, including changes to labels,
	// annotations and the container environment used by the naming policy.
	if c.pod == pod.Meta && c.lastContainerID == containerID {
		return true
	}

	for _, container := range pod.Meta.Pod.Containers {
		if container.Id == containerID {
			c.pod = pod.Meta
			c.podIdentity.Name, c.podIdentity.Namespace = store.ServiceNameNamespaceForMetadata(c.pod, container.Name)
			return true
		}
	}

	return false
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
