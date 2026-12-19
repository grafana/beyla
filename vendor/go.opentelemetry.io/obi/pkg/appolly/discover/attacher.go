// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover // import "go.opentelemetry.io/obi/pkg/appolly/discover"

import (
	"context"
	"fmt"
	"log/slog"
	stdmaps "maps"
	"os"
	"slices"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/dotnet"
	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	javaagent "go.opentelemetry.io/obi/pkg/internal/java"
	"go.opentelemetry.io/obi/pkg/internal/nodejs"
	"go.opentelemetry.io/obi/pkg/internal/transform/route/harvest"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"
)

// Swappable in tests so attacher tests don't depend on memlock permissions.
var removeMemlock = rlimit.RemoveMemlock

// traceAttacher creates the available trace.Tracer implementations (Go HTTP tracer, GRPC tracer, Generic tracer...)
// for each received Instrumentable process and forwards an ebpf.ProcessTracer instance ready to run and start
// instrumenting the executable
type traceAttacher struct {
	log     *slog.Logger
	Cfg     *obi.Config
	Metrics imetrics.Reporter

	ExternalSpanExport bool

	// processInstances keeps track of the instances of each process. This will help making sure
	// that we don't remove the BPF resources of an executable until all their instances are removed
	// are stopped
	processInstances maps.Map2[ebpf.ExecutableKey, app.PID, *exec.FileInfo]

	// keeps a copy of all the tracers for a given executable path
	existingTracers     map[ebpf.ExecutableKey]executableTracer
	nodeInjector        *nodejs.NodeInjector
	javaInjector        *javaagent.JavaInjector
	reusableTracer      *ebpf.ProcessTracer
	reusableGoTracer    *ebpf.ProcessTracer
	commonTracers       []ebpf.Tracer
	commonTracersLoaded bool

	// Usually, only ebpf.Tracer implementations will send spans data to the read decorator.
	// But on each new process, we will send a "process alive" span type to the read decorator, whose
	// unique purpose is to notify other parts of the system that this process is active, even
	// if no spans are detected. This would allow, for example, to start instrumenting this process
	// from the Process metrics pipeline even before it starts to do/receive requests.
	SpanSignalsShortcut *msg.Queue[[]request.Span]
	RuntimeMetrics      *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot]

	// InputInstrumentables is the input channel for the traceAttacher, where it receives information
	// about the instrumentables that traversed the whole process discovery pipeline, so they need to
	// be instrumented.
	InputInstrumentables *msg.Queue[[]Event[ebpf.Instrumentable]]

	// OutputTracerEvents communicates the process discovery pipeline with the instrumentation pipeline.
	// This queue will forward any newly discovered process to the instrumentation pipeline.
	OutputTracerEvents *msg.Queue[Event[*ebpf.Instrumentable]]

	// EbpfEventContext allows to set the common PID filter that's used to filter out events we don't need
	EbpfEventContext *ebpfcommon.EBPFEventContext

	// Extracts HTTP routes from executables
	routeHarvester *harvest.RouteHarvester

	// Is able to find process lifetime duration
	processAgeFunc func(app.PID) time.Duration

	DynamicSelector *DynamicSelector

	// processResourceDetector finds resources like the service.name, service.namespace and service.version,
	// from the process binary or the process deployment directory.
	processResourceDetector *metadata.ProcessResourceDetector
}

type executableTracer struct {
	tracer     *ebpf.ProcessTracer
	generation uint64
}

func executableKey(fileInfo *exec.FileInfo) ebpf.ExecutableKey {
	return ebpf.ExecutableKey{Dev: fileInfo.Dev(), Ino: fileInfo.Ino()}
}

func traceAttacherProvider(ta *traceAttacher) swarm.InstanceFunc {
	return ta.attacherLoop
}

func (ta *traceAttacher) attacherLoop(_ context.Context) (swarm.RunFunc, error) {
	ta.log = slog.With("component", "discover.traceAttacher")
	ta.existingTracers = map[ebpf.ExecutableKey]executableTracer{}
	ta.nodeInjector = nodejs.NewNodeInjector(ta.Cfg)
	javaInjector, err := javaagent.NewJavaInjector(ta.Cfg)
	if err != nil {
		ta.log.Warn("unable to inject OBI java agent, Java TLS telemetry generation will not work", "error", err)
	} else {
		ta.javaInjector = javaInjector
	}
	ta.processInstances = maps.Map2[ebpf.ExecutableKey, app.PID, *exec.FileInfo]{}
	ta.EbpfEventContext.CommonPIDsFilter = ebpfcommon.NewPIDsFilter(&ta.Cfg.Discovery, slog.With("component", "ebpfCommon.CommonPIDsFilter"), ta.Metrics)
	if ta.RuntimeMetrics != nil {
		ta.EbpfEventContext.RuntimeMetrics = runtimemetrics.NewQueueSender(ta.RuntimeMetrics)
	}
	ta.routeHarvester = harvest.NewRouteHarvester(&ta.Cfg.Discovery.RouteHarvestConfig, ta.Cfg.Discovery.DisabledRouteHarvesters, ta.Cfg.Discovery.RouteHarvesterTimeout)
	ta.processAgeFunc = ProcessAgeFunc()
	ta.processResourceDetector = metadata.NewProcessResourceDetectorWithConfig(&ta.Cfg.Discovery)

	if err := ta.init(); err != nil {
		ta.log.Error("cant start process tracer. Stopping it", "error", err)
		return nil, err
	}

	in := ta.InputInstrumentables.Subscribe(msg.SubscriberName("traceAttacher"))
	return func(ctx context.Context) {
		defer ta.OutputTracerEvents.Close()

		var dotnetSessions *dotnet.SessionManager
		if ta.RuntimeMetrics != nil && ta.Cfg.AppRuntimeMetricsEnabled() {
			dotnetSessions = dotnet.NewSessionManager(ctx, ta.Cfg.DotnetRuntimeMetrics.SamplingInterval, ta.Cfg.DotnetRuntimeMetrics.Timeout, ta.RuntimeMetrics)
			defer dotnetSessions.Close()
		}

		// One slot for both queues: a Java attach switches OBI's credentials
		// process-wide, which a concurrent injection of any runtime would run
		// under.
		injectionSlot := newInjectionSlot()

		var javaInjections *injectionQueue[javaagent.InjectionTarget]
		if ta.javaInjector != nil {
			javaInjections = newJavaInjectionQueue(ta.log, injectionSlot, ta.javaInjector.NewExecutable)
			javaInjections.start(ctx)
			defer javaInjections.wait()
		}

		var nodeInjections *injectionQueue[nodejs.InjectionTarget]
		if ta.nodeInjector != nil {
			nodeInjections = newNodeInjectionQueue(ta.log, injectionSlot, ta.nodeInjector.Inject)
			nodeInjections.start(ctx)
			defer nodeInjections.wait()
		}

		swarms.ForEachInput(ctx, in, ta.log.Debug, func(instrumentables []Event[ebpf.Instrumentable]) {
			// Sampler updates wait for the rest of their batch, so a worker whose master
			// leaves in the same refresh no longer defers to that master's update.
			var updates []*ebpf.Instrumentable
			for _, instr := range instrumentables {
				ta.log.Debug("Instrumentable", "created", instr.Type, "type", instr.Obj.Type,
					"exec", instr.Obj.FileInfo.CmdExePath(), "pid", instr.Obj.FileInfo.Pid())
				switch instr.Type {
				case EventUpdated:
					updates = append(updates, &instr.Obj)
				case EventCreated:
					ta.resolveServiceMetadata(&instr.Obj)

					var nodeTarget *nodejs.InjectionTarget
					if nodeInjections != nil && ta.nodeInjector.Accepts(&instr.Obj) {
						target, err := nodejs.InjectionTargetFrom(&instr.Obj)
						if err != nil {
							ta.log.Warn("unable to capture stable node injection target, "+
								"Node.js trace correlation and runtime metrics will not work",
								"pid", instr.Obj.FileInfo.Pid(), "error", err)
						} else {
							nodeTarget = &target
						}
					}

					var javaTarget *javaagent.InjectionTarget
					if javaInjections != nil && instr.Obj.Type == svc.InstrumentableJava {
						target, err := javaagent.InjectionTargetFrom(&instr.Obj)
						if err != nil {
							ta.log.Warn("unable to capture stable java injection target, Java TLS telemetry will not work",
								"pid", instr.Obj.FileInfo.Pid(), "error", err)
						} else {
							javaTarget = &target
						}
					}

					if ok := ta.getTracer(ctx, &instr.Obj); ok {
						ta.addProcessInstances(&instr.Obj)
						if dotnetSessions != nil && instr.Obj.Type == svc.InstrumentableDotnet &&
							instr.Obj.FileInfo.ServiceAttrs().Features.AppRuntime() &&
							instr.Obj.FileInfo.ServiceAttrs().ExportModes.CanExportMetrics() {
							if err := dotnetSessions.Start(instr.Obj.FileInfo); err != nil {
								ta.log.Warn("unable to start .NET runtime metrics", "pid", instr.Obj.FileInfo.Pid(), "error", err)
							}
						}
						ta.OutputTracerEvents.SendCtx(ctx, Event[*ebpf.Instrumentable]{Type: EventCreated, Obj: &instr.Obj})
					}

					// Injection blocks for up to the Java attach timeout, so it is
					// queued after the PID is allowed through the eBPF filter, and
					// runs off the discovery loop. The target is copied out here so
					// the injection does not share instr.Obj with the consumers it
					// was just sent to.
					if javaTarget != nil {
						javaInjections.enqueue(*javaTarget)
					}

					// Node injection waits on the runtime and on the
					// application's files, so it is queued for the same reason.
					if nodeTarget != nil {
						nodeInjections.enqueue(*nodeTarget)
					}

					if instr.Obj.FileInfo.ELF() != nil {
						_ = instr.Obj.FileInfo.ELF().Close()
					}
				case EventDeleted:
					if dotnetSessions != nil {
						dotnetSessions.Remove(instr.Obj.FileInfo)
					}
					ta.notifyProcessDeletion(ctx, &instr.Obj)
				}
			}

			for _, update := range updates {
				ta.updateSampler(update)
			}
		})
	}, nil
}

func syncServiceMetadata(dst, src *exec.FileInfo) {
	if dst == nil || src == nil || dst == src {
		return
	}
	dstAttrs := dst.ServiceAttrs()
	srcAttrs := src.ServiceAttrs()

	// 1. Service UID name precedence: Explicit (non-auto) > auto-derived > empty
	switch {
	case srcAttrs.UID.Name != "" && !src.AutoName():
		if dst.AutoName() || dstAttrs.UID.Name == "" {
			dst.SetExplicitServiceName(srcAttrs.UID.Name)
		}
	case dstAttrs.UID.Name != "" && !dst.AutoName():
		if src.AutoName() || srcAttrs.UID.Name == "" {
			src.SetExplicitServiceName(dstAttrs.UID.Name)
		}
	case srcAttrs.UID.Name != "" && dstAttrs.UID.Name == "":
		dst.SetAutoServiceName(srcAttrs.UID.Name)
	case dstAttrs.UID.Name != "" && srcAttrs.UID.Name == "":
		src.SetAutoServiceName(dstAttrs.UID.Name)
	default:
		// If both sides already possess distinct non-empty auto-derived names, retain each side's derivation.
	}

	// 2. Synchronize metadata attributes (e.g. service.version)
	if len(srcAttrs.Metadata) > 0 && len(dstAttrs.Metadata) == 0 {
		m := make(map[attr.Name]string, len(srcAttrs.Metadata))
		stdmaps.Copy(m, srcAttrs.Metadata)
		dst.SetMetadata(m)
	} else if len(dstAttrs.Metadata) > 0 && len(srcAttrs.Metadata) == 0 {
		m := make(map[attr.Name]string, len(dstAttrs.Metadata))
		stdmaps.Copy(m, dstAttrs.Metadata)
		src.SetMetadata(m)
	}
}

func (ta *traceAttacher) resolveServiceMetadata(ie *ebpf.Instrumentable) {
	ta.processResourceDetector.ResolveMetadata(ie.Type, ie.FileInfo)
	if source := ie.FileInfo.RuntimeMetricServiceSource(); source != nil && source != ie.FileInfo {
		ta.processResourceDetector.ResolveMetadata(ie.Type, source)
		syncServiceMetadata(ie.FileInfo, source)
	}
}

//nolint:cyclop
func (ta *traceAttacher) getTracer(ctx context.Context, ie *ebpf.Instrumentable) bool {
	key := executableKey(ie.FileInfo)
	if existing, ok := ta.existingTracers[key]; ok {
		tracer := existing.tracer
		ta.log.Debug("new process for already instrumented executable",
			"pid", ie.FileInfo.Pid(),
			"child", ie.ChildPids,
			"cmd", ie.FileInfo.CmdExePath())
		ie.FileInfo.SetSDKLanguage(ie.Type)
		// Must be called after we've set the SDKLanguage
		ta.harvestRoutes(ie, true)

		if tracer.Type == ebpf.Generic {
			// We need to do this because generic tracers have shared libraries. For example,
			// a python executable can run an SSL and non-SSL application, so it's not enough
			// to look at the executable, we must ensure this process doesn't have different
			// libraries attached
			if !ta.updateTracerProbes(tracer, ie) {
				return false
			}
		} else {
			ta.monitorPIDs(ctx, ta.reusableGoTracer, ie)
		}
		// allowing the tracer to forward traces from the new PID and its children processes
		ta.monitorPIDs(ctx, tracer, ie)
		ta.Metrics.InstrumentProcess(ie.FileInfo.ExecutableName())
		ta.log.Debug(".done")
		return true
	}

	snap := ie.FileInfo.ServiceAttrs()
	ta.log.Info("instrumenting process",
		"cmd", ie.FileInfo.CmdExePath(),
		"pid", ie.FileInfo.Pid(),
		"ino", ie.FileInfo.Ino(),
		"type", ie.Type,
		"service", snap.UID.Name,
		"logenricher", snap.LogEnricherEnabled,
	)

	// builds a tracer for that executable
	var programs []ebpf.Tracer
	tracerType := ebpf.Generic
	switch ie.Type {
	case svc.InstrumentableGolang:
		// gets all the possible supported tracers for a go program, and filters out
		// those whose symbols are not present in the ELF functions list
		if ta.Cfg.Discovery.SkipGoSpecificTracers || ie.InstrumentationError != nil || ie.Offsets == nil {
			if !ta.Cfg.Discovery.SkipGoSpecificTracers {
				if ie.InstrumentationError != nil {
					ta.log.Warn("Unsupported Go program detected, using generic instrumentation", "error", ie.InstrumentationError)
				} else if ie.Offsets == nil {
					ta.log.Warn("Go program with null offsets detected, using generic instrumentation")
				}
			}
			if ta.reusableTracer != nil {
				// We need to do more than monitor PIDs. It's possible that this new
				// instance of the executable has different DLLs loaded, e.g. libssl.so.
				return ta.reuseTracer(ctx, ta.reusableTracer, ie)
			} else {
				programs = ta.withCommonTracersGroup(newGenericTracersGroup(ta.EbpfEventContext.CommonPIDsFilter, ta.Cfg, ta.Metrics))
			}
		} else {
			if ta.reusableGoTracer != nil {
				return ta.reuseTracer(ctx, ta.reusableGoTracer, ie)
			}
			tracerType = ebpf.Go
			programs = ta.withCommonTracersGroup(newGoTracersGroup(
				ta.EbpfEventContext.CommonPIDsFilter,
				ta.Cfg,
				ta.Metrics,
				ta.ExternalSpanExport,
			))
		}
	case svc.InstrumentableNodejs, svc.InstrumentableDeno, svc.InstrumentableJava, svc.InstrumentableJavaNative, svc.InstrumentableRuby, svc.InstrumentablePython, svc.InstrumentableDotnet, svc.InstrumentableGeneric, svc.InstrumentableRust, svc.InstrumentablePHP, svc.InstrumentableCPP:
		if ta.reusableTracer != nil {
			return ta.reuseTracer(ctx, ta.reusableTracer, ie)
		}
		programs = ta.withCommonTracersGroup(newGenericTracersGroup(ta.EbpfEventContext.CommonPIDsFilter, ta.Cfg, ta.Metrics))
	default:
		ta.log.Warn("unexpected instrumentable type. This is basically a bug", "type", ie.Type)
	}
	if len(programs) == 0 {
		ta.log.Warn("no instrumentable functions found. Ignoring", "pid", ie.FileInfo.Pid(), "cmd", ie.FileInfo.CmdExePath())
		ta.Metrics.InstrumentationError(ie.FileInfo.ExecutableName(), imetrics.InstrumentationErrorNoInstrumentableFunctionsFound)
		return false
	}

	ie.FileInfo.SetSDKLanguage(ie.Type)
	// Must be called after we've set the SDKLanguage
	ta.harvestRoutes(ie, false)

	exe, ok := ta.loadExecutable(ie)
	if !ok {
		ta.Metrics.InstrumentationError(ie.FileInfo.ExecutableName(), imetrics.InstrumentationErrorInspectionFailed)
		return false
	}
	defer exe.Close()

	tracer := ebpf.NewProcessTracer(tracerType, programs, ta.Cfg, ta.Metrics)

	if err := tracer.Init(ta.EbpfEventContext, ta.Cfg); err != nil {
		ta.log.Error("couldn't trace process. Stopping process tracer", "error", err)
		if closeErr := tracer.Close(); closeErr != nil {
			ta.log.Debug("closing process tracer after failed initialization", "error", closeErr)
		}
		ta.Metrics.InstrumentationError(ie.FileInfo.ExecutableName(), imetrics.InstrumentationErrorInspectionFailed)
		return false
	}

	if err := tracer.NewExecutableFile(exe, ie); err != nil {
		if closeErr := tracer.Close(); closeErr != nil {
			ta.log.Debug("closing process tracer after failed executable attachment", "error", closeErr)
		}
		ta.Metrics.InstrumentationError(ie.FileInfo.ExecutableName(), imetrics.InstrumentationErrorAttachingUprobe)
		return false
	}

	ta.dropUnloadedTracers(tracer.Programs)
	ie.Tracer = tracer

	ta.log.Debug("new executable for discovered process",
		"pid", ie.FileInfo.Pid(),
		"child", ie.ChildPids,
		"cmd", ie.FileInfo.CmdExePath(),
		"type", ie.Type)
	// allowing the tracer to forward traces from the discovered PID and its children processes
	ta.monitorPIDs(ctx, tracer, ie)
	ta.existingTracers[key] = executableTracer{
		tracer:     tracer,
		generation: ie.ExecutableGeneration,
	}
	if tracer.Type == ebpf.Generic {
		if ta.reusableTracer != nil {
			ta.monitorPIDs(ctx, ta.reusableTracer, ie)
		} else {
			ta.reusableTracer = tracer
		}
	} else {
		ta.reusableGoTracer = tracer
	}
	ta.Metrics.InstrumentProcess(ie.FileInfo.ExecutableName())
	ta.log.Debug(".done")
	return true
}

// dropUnloadedTracers keeps only the common tracers that survived ProcessTracer.Init in
// loadedPrograms, so PID notifications never reach a tracer without loaded BPF objects
func (ta *traceAttacher) dropUnloadedTracers(loadedPrograms []ebpf.Tracer) {
	if ta.commonTracersLoaded {
		return
	}
	ta.commonTracers = slices.DeleteFunc(ta.commonTracers, func(ct ebpf.Tracer) bool {
		return !slices.Contains(loadedPrograms, ct)
	})
	ta.commonTracersLoaded = true
}

func (ta *traceAttacher) withCommonTracersGroup(tracers []ebpf.Tracer) []ebpf.Tracer {
	if ta.commonTracersLoaded {
		return tracers
	}

	ta.commonTracers = newCommonTracersGroup(ta.Cfg, ta.Metrics, ta.EbpfEventContext.CommonPIDsFilter)

	return append(tracers, ta.commonTracers...)
}

func (ta *traceAttacher) harvestRoutesProcessor(ie *ebpf.Instrumentable, reused bool) {
	routes, err := ta.routeHarvester.HarvestRoutes(ie.FileInfo)
	if err != nil {
		ta.log.Info("encountered error harvesting routes", "error", err, "pid", ie.FileInfo.Pid(), "cmd", ie.FileInfo.CmdExePath())
	} else if routes != nil && len(routes.Routes) > 0 {
		ta.log.Debug("found routes in executable", "pid", ie.FileInfo.Pid(), "routes", routes, "reused", reused)
		m := harvest.RouteMatcherFromResult(*routes)
		ie.FileInfo.SetHarvestedRoutes(m)
	}
}

func (ta *traceAttacher) harvestRoutes(ie *ebpf.Instrumentable, reused bool) {
	if delay, delayTime := ta.routeHarvester.HarvestRoutesDelay(ie.FileInfo); delay {
		procAge := ta.processAgeFunc(ie.FileInfo.Pid())
		if procAge < delayTime {
			time.AfterFunc(delayTime-procAge, func() {
				// sanity check that the program is still up and running and it's the same command
				if exePath, ready := ExecutableReady(ie.FileInfo.Pid()); ready && exePath == ie.FileInfo.CmdExePath() {
					ta.harvestRoutesProcessor(ie, reused)
				}
			})

			return
		}
	}

	ta.harvestRoutesProcessor(ie, reused)
}

func (ta *traceAttacher) loadExecutable(ie *ebpf.Instrumentable) (*os.File, bool) {
	// Open through /proc/<pid>/exe to access executables whose paths on disk
	// belong to a different container mount namespace.
	// Do not use Cilium's eBPF loader based on path, it can't handle execve changing
	// the underlying executable.
	exe, err := ie.FileInfo.OpenExecutable()
	if err != nil {
		ta.log.Debug("can't open executable. Ignoring",
			"error", err, "pid", ie.FileInfo.Pid(), "cmd", ie.FileInfo.CmdExePath())
		return nil, false
	}

	return exe, true
}

func (ta *traceAttacher) reuseTracer(ctx context.Context, tracer *ebpf.ProcessTracer, ie *ebpf.Instrumentable) bool {
	ie.FileInfo.SetSDKLanguage(ie.Type)
	ta.harvestRoutes(ie, true)

	exe, ok := ta.loadExecutable(ie)
	if !ok {
		return false
	}
	defer exe.Close()

	if err := tracer.NewExecutableFile(exe, ie); err != nil {
		ta.log.Debug("Failed to attach uprobes for new executable", "pid", ie.FileInfo.Pid(), "error", err)
		return false
	}

	ta.log.Debug("reusing Generic tracer for",
		"pid", ie.FileInfo.Pid(),
		"child", ie.ChildPids,
		"cmd", ie.FileInfo.CmdExePath(),
		"language", ie.Type)

	ta.monitorPIDs(ctx, tracer, ie)
	ta.existingTracers[executableKey(ie.FileInfo)] = executableTracer{
		tracer:     tracer,
		generation: ie.ExecutableGeneration,
	}
	ta.Metrics.InstrumentProcess(ie.FileInfo.ExecutableName())

	return true
}

func (ta *traceAttacher) updateTracerProbes(tracer *ebpf.ProcessTracer, ie *ebpf.Instrumentable) bool {
	if err := tracer.NewExecutableInstance(ie); err != nil {
		ta.log.Debug("Failed to attach uprobes", "pid", ie.FileInfo.Pid(), "error", err)
		return false
	}

	ta.log.Debug("reusing Generic tracer for",
		"pid", ie.FileInfo.Pid(),
		"child", ie.ChildPids,
		"cmd", ie.FileInfo.CmdExePath(),
		"language", ie.Type)

	return true
}

func (ta *traceAttacher) monitorPIDs(ctx context.Context, tracer *ebpf.ProcessTracer, ie *ebpf.Instrumentable) {
	serviceSource := serviceAttributeSource(ie.FileInfo, ie.FileInfo)
	if serviceSource != ie.FileInfo {
		syncServiceMetadata(ie.FileInfo, serviceSource)
		serviceSource.ApplyServiceDefaults(ie.Type)
	}
	ie.CopyToServiceAttributes()

	if ta.DynamicSelector != nil {
		ta.registerDynamicFileInfo(ie)
	}

	// allowing the tracer to forward traces from the discovered PID and its children processes
	tracer.AllowPID(ie.FileInfo.Pid(), ie.FileInfo.Ns(), ie.FileInfo)
	for _, pid := range ie.ChildPids {
		tracer.AllowPID(pid, ie.FileInfo.Ns(), ie.FileInfo)
	}

	for _, ct := range ta.commonTracers {
		ct.AllowPID(ie.FileInfo.Pid(), ie.FileInfo.Ns(), ie.FileInfo)
		for _, pid := range ie.ChildPids {
			ct.AllowPID(pid, ie.FileInfo.Ns(), ie.FileInfo)
		}
	}

	if ta.SpanSignalsShortcut != nil {
		snap := ie.FileInfo.ServiceAttrs()
		ns := ie.FileInfo.Ns()
		spans := make([]request.Span, 0, len(ie.ChildPids)+1)
		// the forwarded signal must include
		// - Service, which includes several metadata about the process
		// - PID namespace, to allow further kubernetes decoration
		spans = append(spans, request.Span{
			Type:    request.EventTypeProcessAlive,
			Service: snap,
			Pid:     request.PidInfo{Namespace: ns},
		})
		for _, pid := range ie.ChildPids {
			service := snap
			service.ProcPID = pid
			spans = append(spans, request.Span{
				Type:    request.EventTypeProcessAlive,
				Service: service,
				Pid:     request.PidInfo{Namespace: ns},
			})
		}
		ta.SpanSignalsShortcut.SendCtx(ctx, spans)
	}
}

func serviceAttributeSource(lifecycle, fallback *exec.FileInfo) *exec.FileInfo {
	if lifecycle != nil {
		if source := lifecycle.RuntimeMetricServiceSource(); source != nil {
			return source
		}
	}
	return fallback
}

func blockPIDLifecycle(
	tracer ebpf.Tracer,
	pid app.PID,
	ns uint32,
	lifecycle *exec.FileInfo,
) {
	if lifecycleTracer, ok := tracer.(ebpf.LifecyclePIDBlocker); ok {
		lifecycleTracer.BlockPIDLifecycle(pid, ns, lifecycle)
		return
	}
	tracer.BlockPID(pid, ns)
}

func (ta *traceAttacher) registerDynamicFileInfo(ie *ebpf.Instrumentable) {
	owner := ie.FileInfo.ServiceAttrs().DynamicSelectorPID
	if owner == 0 {
		owner = ie.FileInfo.Pid()
	}
	ta.DynamicSelector.RegisterFileInfo(owner, ie.FileInfo)
	ta.DynamicSelector.RegisterFileInfo(ie.FileInfo.Pid(), ie.FileInfo)
	for _, pid := range ie.ChildPids {
		ta.DynamicSelector.RegisterFileInfo(pid, ie.FileInfo)
	}
}

func (ta *traceAttacher) unregisterDynamicFileInfo(ie *ebpf.Instrumentable) {
	if ta.DynamicSelector == nil {
		return
	}
	owner := ie.FileInfo.ServiceAttrs().DynamicSelectorPID
	if owner == 0 {
		owner = ie.FileInfo.Pid()
	}
	ta.DynamicSelector.UnregisterFileInfo(owner, ie.FileInfo)
	ta.DynamicSelector.UnregisterFileInfo(ie.FileInfo.Pid(), ie.FileInfo)
	for _, pid := range ie.ChildPids {
		ta.DynamicSelector.UnregisterFileInfo(pid, ie.FileInfo)
	}
}

// by PID, so the exit of a process whose attach failed can neither release nor pin the executable's tracer
func (ta *traceAttacher) addProcessInstances(ie *ebpf.Instrumentable) {
	key := executableKey(ie.FileInfo)
	ta.processInstances.Put(key, ie.FileInfo.Pid(), ie.FileInfo)
	for _, pid := range ie.ChildPids {
		ta.processInstances.Put(key, pid, ie.FileInfo)
	}
}

// updateSampler applies a refreshed sampler to the PID's own FileInfo. As when the PIDs were
// instrumented, the service source they share (a Python master, or a parent traced with its
// children) samples for all of them, so only the source's own update rewrites their eBPF
// samplers.
func (ta *traceAttacher) updateSampler(ie *ebpf.Instrumentable) {
	ie.FileInfo.SetSampler(ie.SamplerConfig)

	key := executableKey(ie.FileInfo)
	instance, ok := ta.processInstances.Get(key, ie.FileInfo.Pid())
	if !ok {
		return
	}

	source := serviceAttributeSource(instance, instance)
	sourceInstance, _ := ta.processInstances.Get(key, source.Pid())
	if source != ie.FileInfo && sourceInstance == source {
		return
	}
	source.SetSampler(ie.SamplerConfig)

	tracer := ta.existingTracers[key].tracer
	if tracer == nil {
		return
	}

	for pid, lifecycle := range ta.processInstances[key] {
		if serviceAttributeSource(lifecycle, lifecycle) == source {
			tracer.UpdatePIDSampler(pid, lifecycle.Ns(), source)
		}
	}
}

func (ta *traceAttacher) notifyProcessDeletion(ctx context.Context, ie *ebpf.Instrumentable) {
	ta.unregisterDynamicFileInfo(ie)
	key := executableKey(ie.FileInfo)
	if _, instrumented := ta.processInstances.Get(key, ie.FileInfo.Pid()); !instrumented {
		return
	}
	ta.processInstances.Delete(key, ie.FileInfo.Pid())

	if existing, ok := ta.existingTracers[key]; ok {
		tracer := existing.tracer
		ie.ExecutableGeneration = existing.generation
		ta.log.Info("process ended for already instrumented executable",
			"cmd", ie.FileInfo.CmdExePath(),
			"pid", ie.FileInfo.Pid(),
			"ino", ie.FileInfo.Ino(),
			"type", ie.Type,
			"service", ie.FileInfo.ServiceAttrs().UID.Name,
		)
		// notifying the tracer to block any trace from that PID
		// to avoid that a new process reusing this PID could send traces
		// unless explicitly allowed
		ta.Metrics.UninstrumentProcess(ie.FileInfo.ExecutableName())
		tracer.BlockPIDLifecycle(ie.FileInfo.Pid(), ie.FileInfo.Ns(), ie.FileInfo)
		for _, pid := range ie.ChildPids {
			tracer.BlockPID(pid, ie.FileInfo.Ns())
		}
		for _, ct := range ta.commonTracers {
			blockPIDLifecycle(ct, ie.FileInfo.Pid(), ie.FileInfo.Ns(), ie.FileInfo)
			for _, pid := range ie.ChildPids {
				ct.BlockPID(pid, ie.FileInfo.Ns())
			}
		}

		// if there are no more trace instances for a program, we need to notify that
		// the tracer needs to be stopped and deleted.
		// We don't remove kernel-based traces as there is only one tracer per host
		if len(ta.processInstances[key]) == 0 {
			delete(ta.existingTracers, key)
			ie.Tracer = tracer
			ta.OutputTracerEvents.SendCtx(ctx, Event[*ebpf.Instrumentable]{Type: EventDeleted, Obj: ie})
		} else {
			ta.OutputTracerEvents.SendCtx(ctx, Event[*ebpf.Instrumentable]{Type: EventInstanceDeleted, Obj: ie})
		}
	}
}

func (ta *traceAttacher) init() error {
	if err := removeMemlock(); err != nil {
		return fmt.Errorf("removing memory lock: %w", err)
	}
	return nil
}
