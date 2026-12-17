// Package appolly provides public access to eBPF application observability as a library
package appolly

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	obiAppolly "go.opentelemetry.io/obi/pkg/appolly"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/traces"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/exceptions"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"
	"go.opentelemetry.io/obi/pkg/transform"

	"github.com/grafana/beyla/v3/pkg/beyla"
	"github.com/grafana/beyla/v3/pkg/internal/discover"
	msg2 "github.com/grafana/beyla/v3/pkg/internal/helpers/msg"
	"github.com/grafana/beyla/v3/pkg/internal/pipe"
)

var errShutdownTimeout = errors.New("graceful shutdown has timed out")

func log() *slog.Logger {
	return slog.With("component", "beyla.Instrumenter")
}

// Instrumenter finds and instrument a service/process, and forwards the traces as
// configured by the user
type Instrumenter struct {
	config    *beyla.Config
	ctxInfo   *global.ContextInfo
	tracersWg *sync.WaitGroup
	bp        *swarm.Runner

	// tracesInput is used to communicate the found traces between the ProcessFinder and
	// the ProcessTracer.
	tracesInput       *msg.Queue[[]request.Span]
	processEventInput *msg.Queue[exec.ProcessEvent]
	peGraphBuilder    *swarm.Instancer

	// global data structures for all eBPF tracers
	ebpfEventContext *ebpfcommon.EBPFEventContext

	runtimeMetrics *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot]
}

// New Instrumenter, given a Config. The decorated process events are sent to processEvents.
func New(ctx context.Context, ctxInfo *global.ContextInfo, config *beyla.Config, processEvents *msg.Queue[exec.ProcessEvent]) (*Instrumenter, error) {
	setupFeatureContextInfo(ctx, ctxInfo, config)

	tracesInput := msg2.QueueFromConfig[[]request.Span](config.AsOBI(), "tracesInput")

	swi := &swarm.Instancer{}
	obiCfg := config.AsOBI()

	processEventsInput := msg2.QueueFromConfig[exec.ProcessEvent](config.AsOBI(), "processEventsInput")
	processEventsHostDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config.AsOBI(), "processEventsHostDecorated")

	swi.Add(traces.HostProcessEventDecoratorProvider(
		&obiCfg.Attributes.InstanceID,
		processEventsInput,
		processEventsHostDecorated,
	))

	processEventsKubeDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config.AsOBI(), "processEventsKubeDecorated")
	swi.Add(transform.KubeProcessEventDecoratorProviderWithDetectors(
		ctxInfo,
		&obiCfg.Attributes.Kubernetes,
		obiCfg.ResourceDetectors,
		processEventsHostDecorated,
		processEventsKubeDecorated,
	))

	processEventsDockerDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config.AsOBI(), "processEventsDockerDecorated")
	swi.Add(transform.DockerProcessEventDecoratorProvider(
		ctxInfo,
		processEventsKubeDecorated,
		processEventsDockerDecorated,
	))

	swi.Add(transform.CloudProcessEventDecoratorProviderWithConfig(
		ctxInfo, obiCfg.NameResolver, processEventsDockerDecorated, processEvents,
	), swarm.WithID("CloudProcessEventDecorator"))

	runtimeMetrics := newRuntimeMetricsQueue(config.AsOBI())
	ebpfEventContext := ebpfcommon.NewEBPFEventContext()
	ebpfEventContext.Instrumentations = obiCfg.InstrumentationSelection()
	if obiCfg.ExceptionsEnabled() && obiCfg.Logs.Enabled() {
		if ctxInfo.ExceptionInput == nil {
			ctxInfo.ExceptionInput = msg2.QueueFromConfig[[]exceptions.Event](obiCfg, "exceptions")
		}
		ebpfEventContext.ExceptionInput = ctxInfo.ExceptionInput
	}
	ctxInfo.AppO11y.EBPFEventContext = ebpfEventContext

	bp, err := pipe.Build(ctx, config, ctxInfo, tracesInput, processEvents, runtimeMetrics)
	if err != nil {
		return nil, fmt.Errorf("can't instantiate instrumentation pipeline: %w", err)
	}

	return &Instrumenter{
		config:            config,
		ctxInfo:           ctxInfo,
		tracersWg:         &sync.WaitGroup{},
		tracesInput:       tracesInput,
		processEventInput: processEventsInput,
		bp:                bp,
		peGraphBuilder:    swi,
		ebpfEventContext:  ebpfEventContext,
		runtimeMetrics:    runtimeMetrics,
	}, nil
}

func newRuntimeMetricsQueue(config *obi.Config) *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot] {
	jointMetricsConfig := obiAppolly.JoinMetricsConfig(config)
	runtimeMetricsEnabled := runtimemetrics.EnabledFeatures(jointMetricsConfig.Features)

	if !runtimeMetricsEnabled.Any() ||
		!jointMetricsConfig.Features.AnyAppO11yMetric() ||
		(!config.OTELMetrics.EndpointEnabled() && !config.Prometheus.EndpointEnabled()) {
		return nil
	}

	return msg2.QueueFromConfig[[]runtimemetrics.RuntimeMetricSnapshot](config, "runtimeMetrics")
}

// FindAndInstrument searches in background for any new executable matching the
// selection criteria.
// Returns a channel that is closed when the Instrumenter completed all its tasks.
// This is: when the context is cancelled, it has unloaded all the eBPF probes.
func (i *Instrumenter) FindAndInstrument(ctx context.Context) error {
	finder := discover.NewProcessFinder(i.config, i.ctxInfo, i.tracesInput, i.runtimeMetrics, i.ebpfEventContext)
	processEvents, err := finder.Start(ctx)
	if err != nil {
		return fmt.Errorf("couldn't start Process Finder: %w", err)
	}

	// In the background process any process found events and annotate them with
	// the Host or Kubernetes metadata
	graph, err := i.peGraphBuilder.Instance(ctx)
	if err == nil {
		go i.processEventsPipeline(ctx, graph)
	} else {
		return fmt.Errorf("couldn't start Process Event pipeline: %w", err)
	}

	// In background, listen indefinitely for each new process and run its
	// associated ebpf.ProcessTracer once it is found.
	if processEvents != nil {
		go i.instrumentedEventLoop(ctx, processEvents)
	}

	// TODO: wait until all the resources have been freed/unmounted
	return nil
}

func (i *Instrumenter) instrumentedEventLoop(ctx context.Context, processEvents <-chan obiDiscover.Event[*ebpf.Instrumentable]) {
	log := log()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-processEvents:
			if !ok {
				log.Debug("processEvents channel closed, stopping")
				return
			}

			switch ev.Type {
			case obiDiscover.EventCreated:
				pt := ev.Obj
				log.Debug("running tracer for new process",
					"inode", pt.FileInfo.Ino, "pid", pt.FileInfo.Pid, "exec", pt.FileInfo.CmdExePath)
				if pt.Tracer != nil {
					i.tracersWg.Add(1)
					go func() {
						defer i.tracersWg.Done()
						pt.Tracer.Run(ctx, i.ebpfEventContext, i.tracesInput)
					}()
				}
				i.handleAndDispatchProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventCreated, File: pt.FileInfo})
			case obiDiscover.EventDeleted:
				dp := ev.Obj
				log.Debug("stopping ProcessTracer because there are no more instances of such process",
					"inode", dp.FileInfo.Ino, "pid", dp.FileInfo.Pid, "exec", dp.FileInfo.CmdExePath)
				if dp.Tracer != nil {
					dp.Tracer.UnlinkExecutable(dp.FileInfo, dp.ExecutableGeneration)
				}
				i.handleAndDispatchProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: dp.FileInfo})
			case obiDiscover.EventInstanceDeleted:
				i.handleAndDispatchProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: ev.Obj.FileInfo})
			default:
				log.Error("BUG ALERT! unknown event type", "type", ev.Type)
			}
		}
	}
}

// ReadAndForward keeps listening for traces in the BPF map, then reads,
// processes and forwards them
func (i *Instrumenter) ReadAndForward(ctx context.Context) error {
	log := log()
	log.Debug("creating instrumentation pipeline")

	log.Info("Starting main node")

	i.bp.Start(ctx)

	<-i.bp.Done() //nolint:errcheck // Shutdown errors are reported by stop below.

	log.Info("exiting auto-instrumenter")

	err := i.stop()
	if err != nil {
		return fmt.Errorf("failed to stop auto-instrumenter: %w", err)
	}

	return nil
}

func (i *Instrumenter) stop() error {
	log := log()

	stopped := make(chan struct{})
	go func() {
		log.Debug("stopped searching for new processes to instrument. Waiting for the eBPF tracers to be unloaded")
		i.tracersWg.Wait()
		stopped <- struct{}{}
		log.Debug("tracers unloaded, exiting FindAndInstrument")
	}()

	select {
	case <-time.After(i.config.ShutdownTimeout):
		return errShutdownTimeout
	case <-stopped:
		return nil
	}
}

func (i *Instrumenter) handleAndDispatchProcessEvent(pe exec.ProcessEvent) {
	if pe.Type == exec.ProcessEventTerminated && pe.File != nil {
		if serviceFile := pe.ServiceFile(); serviceFile != nil {
			if final, ok := serviceFile.TakePythonRuntimeMetricFinal(pe.File.Pid()); ok {
				pe.FinalPythonRuntimeMetrics = append(pe.FinalPythonRuntimeMetrics, final)
			}
		}
	}
	i.processEventInput.Send(pe)
}

func setupFeatureContextInfo(ctx context.Context, ctxInfo *global.ContextInfo, config *beyla.Config) {
	ctxInfo.AppO11y.ReportRoutes = config.Routes != nil
	setupKubernetes(ctx, ctxInfo)
}

// setupKubernetes sets up common Kubernetes database and API clients that need to be accessed
// from different stages in the Beyla pipeline
func setupKubernetes(ctx context.Context, ctxInfo *global.ContextInfo) {
	if !ctxInfo.K8sInformer.IsKubeEnabled() {
		return
	}

	if err := refreshK8sInformerCache(ctx, ctxInfo); err != nil {
		slog.Error("can't init Kubernetes informer. You can't setup Kubernetes discovery and your"+
			" traces won't be decorated with Kubernetes metadata", "error", err)
		ctxInfo.K8sInformer.ForceDisable()
		// Kubernetes turned out to be unavailable, so Docker becomes the fallback for
		// container metadata. Start its event watcher now: buildCommonContextInfo skipped
		// it earlier because Kubernetes was still considered enabled at that point.
		ctxInfo.DockerMetadata.Start(ctx)
		return
	}
}

func refreshK8sInformerCache(ctx context.Context, ctxInfo *global.ContextInfo) error {
	// force the cache to be populated and cached
	_, err := ctxInfo.K8sInformer.Get(ctx)
	return err
}

func (i *Instrumenter) processEventsPipeline(ctx context.Context, graph *swarm.Runner) {
	graph.Start(ctx)
	// run until either the graph is finished or the context is cancelled
	select {
	case <-graph.Done(): //nolint:errcheck // This background pipeline only needs completion.
	case <-ctx.Done():
	}
}
