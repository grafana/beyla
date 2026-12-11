// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover // import "go.opentelemetry.io/obi/pkg/appolly/discover"

import (
	"context"
	"errors"
	"fmt"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/gpuevent"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/logenricher"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tpinjector"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"
)

type ProcessFinder struct {
	cfg              *obi.Config
	ctxInfo          *global.ContextInfo
	tracesInput      *msg.Queue[[]request.Span]
	runtimeMetrics   *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot]
	ebpfEventContext *ebpfcommon.EBPFEventContext
	doneChan         <-chan error
}

func NewProcessFinder(
	cfg *obi.Config,
	ctxInfo *global.ContextInfo,
	tracesInput *msg.Queue[[]request.Span],
	runtimeMetrics *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot],
	ebpfEventContext *ebpfcommon.EBPFEventContext,
) *ProcessFinder {
	return &ProcessFinder{
		cfg:              cfg,
		ctxInfo:          ctxInfo,
		tracesInput:      tracesInput,
		runtimeMetrics:   runtimeMetrics,
		ebpfEventContext: ebpfEventContext,
	}
}

type processFinderStartConfig struct {
	enrichedProcessEvents *msg.Queue[[]Event[ProcessAttrs]]
	dynamicSelector       *DynamicSelector
	criteriaUpdates       *services.CriteriaUpdates
}

// ProcessFinderStartOpt allows overriding some internal behavior of ProcessFinder.Start method.
// This is useful for vendoring OBI inside another collector
type ProcessFinderStartOpt func(*processFinderStartConfig)

// WithEnrichedProcessEvents allows overriding the enrichedProcessEvents internal communication queue.
// This is useful for components that vendor OBI and want to listen for process events that have been already
// enriched with extra metadata (e.g. Kubernetes)
func WithEnrichedProcessEvents(enrichedProcessEvents *msg.Queue[[]Event[ProcessAttrs]]) ProcessFinderStartOpt {
	return func(cfg *processFinderStartConfig) {
		cfg.enrichedProcessEvents = enrichedProcessEvents
	}
}

// WithDynamicSelector supplies the OBI dynamic selection set. Caller can pass discover.NewDynamicSelector()
// and later mutate it with AddPID/AddPIDs/AddK8sWorkload/RemovePIDs. When non-nil, the finder wires
// it to the matcher and removed-PID notifications are used for synthetic deletes.
func WithDynamicSelector(selector *DynamicSelector) ProcessFinderStartOpt {
	return func(cfg *processFinderStartConfig) {
		cfg.dynamicSelector = selector
	}
}

// WithCriteriaUpdater refreshes static discovery criteria through updater.Update.
func WithCriteriaUpdater(updater *CriteriaUpdater) ProcessFinderStartOpt {
	return func(cfg *processFinderStartConfig) { cfg.criteriaUpdates = updater.Updates() }
}

// Start the ProcessFinder pipeline in background. It returns a channel where each new discovered
// ebpf.ProcessTracer will be notified.
func (pf *ProcessFinder) Start(ctx context.Context, opts ...ProcessFinderStartOpt) (<-chan Event[*ebpf.Instrumentable], error) {
	startConfig := processFinderStartConfig{}
	for _, opt := range opts {
		opt(&startConfig)
	}

	updates := startConfig.criteriaUpdates
	if updates == nil {
		updates = pf.ctxInfo.CriteriaUpdates
	}

	if updates != nil && startConfig.dynamicSelector != nil {
		return nil, errors.New("criteria updates cannot be combined with a dynamic PID selector")
	}

	tracerEvents := msgh.QueueFromConfig[Event[*ebpf.Instrumentable]](pf.cfg, pf.ctxInfo.Metrics, "tracerEvents")

	logDeprecationAndConflicts(pf.cfg)
	configCriteria := FindingCriteria(pf.cfg)

	if updates != nil {
		configCriteria, _ = updates.Current()
	}

	var appDynamicSelector *dynamicPIDSignalView
	if startConfig.dynamicSelector != nil {
		appDynamicSelector = startConfig.dynamicSelector.appSignals()
	}

	swi := swarm.Instancer{}
	processEvents := msgh.QueueFromConfig[[]Event[ProcessAttrs]](pf.cfg, pf.ctxInfo.Metrics, "processEvents")

	var rescan ProcessWatcherRescan
	if appDynamicSelector != nil {
		rescan = ProcessWatcherRescan{
			AddedPIDs:      appDynamicSelector.AddedPIDsNotifyContext(ctx),
			TargetsChanged: startConfig.dynamicSelector.TargetsChangedNotifyContext(ctx),
		}
	}
	swi.Add(swarm.DirectInstance(ProcessWatcherWithCriteriaUpdates(pf.cfg, pf.ebpfEventContext, processEvents, configCriteria, rescan, updates)),
		swarm.WithID("ProcessWatcher"))

	kubeEnrichedEvents := msgh.QueueFromConfig[[]Event[ProcessAttrs]](pf.cfg, pf.ctxInfo.Metrics, "kubeEnrichedEvents")
	swi.Add(WatcherKubeEnricherProvider(pf.ctxInfo.K8sInformer, processEvents, kubeEnrichedEvents),
		swarm.WithID("WatcherKubeEnricher"))

	enrichedProcessEvents := startConfig.enrichedProcessEvents
	if enrichedProcessEvents == nil {
		enrichedProcessEvents = msgh.QueueFromConfig[[]Event[ProcessAttrs]](pf.cfg, pf.ctxInfo.Metrics, "enrichedProcessEvents")
	}
	swi.Add(DockerDiscoveryDecoratorProvider(
		pf.ctxInfo.K8sInformer,
		pf.ctxInfo.DockerMetadata,
		kubeEnrichedEvents,
		enrichedProcessEvents,
	), swarm.WithID("DockerDiscoveryDecoratorProvider"))

	langEnrichedEvents := msgh.QueueFromConfig[[]Event[ProcessAttrs]](pf.cfg, pf.ctxInfo.Metrics, "languageEnrichedEvents")
	swi.Add(LanguageDecoratorProvider(
		pf.cfg,
		enrichedProcessEvents,
		langEnrichedEvents,
	), swarm.WithID("LanguageDecoratorProvider"))

	criteriaFilteredEvents := msgh.QueueFromConfig[[]Event[ProcessMatch]](pf.cfg, pf.ctxInfo.Metrics, "criteriaFilteredEvents")
	swi.Add(criteriaMatcherProvider(pf.cfg, langEnrichedEvents, criteriaFilteredEvents, configCriteria, startConfig.dynamicSelector, updates),
		swarm.WithID("CriteriaMatcher"))
	swi.Add(dynamicMatcherProvider(langEnrichedEvents, criteriaFilteredEvents, appDynamicSelector),
		swarm.WithID("DynamicMatcher"))

	executableTypes := msgh.QueueFromConfig[[]Event[ebpf.Instrumentable]](pf.cfg, pf.ctxInfo.Metrics, "executableTypes")
	swi.Add(ExecTyperProvider(pf.cfg, pf.ctxInfo.Metrics, pf.ctxInfo.K8sInformer, criteriaFilteredEvents, executableTypes),
		swarm.WithID("ExecTyper"))

	processContextEnrichedTypes := msgh.QueueFromConfig[[]Event[ebpf.Instrumentable]](pf.cfg, pf.ctxInfo.Metrics, "processContextEnrichedTypes")
	swi.Add(ProcessContextDecoratorProvider(pf.cfg.Discovery.ProcessContextPollInterval, executableTypes, processContextEnrichedTypes),
		swarm.WithID("ProcessContextDecorator"))

	// we could subscribe ContainerStoreUpdater directly to the executableTypes queue and not providing any output channel
	// but forcing the output by the executableTypesReplica channel only after the Container DB has been updated
	// prevents race conditions in later stages of the pipeline
	storedExecutableTypes := msgh.QueueFromConfig[[]Event[ebpf.Instrumentable]](pf.cfg, pf.ctxInfo.Metrics, "storedExecutableTypes")
	swi.Add(ContainerStoreUpdaterProvider(pf.ctxInfo.K8sInformer, processContextEnrichedTypes, storedExecutableTypes),
		swarm.WithID("ContainerStoreUpdater"))
	swi.Add(traceAttacherProvider(&traceAttacher{
		Cfg:                 pf.cfg,
		OutputTracerEvents:  tracerEvents,
		Metrics:             pf.ctxInfo.Metrics,
		ExternalSpanExport:  pf.ctxInfo.ExternalSpanExport,
		SpanSignalsShortcut: pf.tracesInput,
		RuntimeMetrics:      pf.runtimeMetrics,
		DynamicSelector:     startConfig.dynamicSelector,

		InputInstrumentables: storedExecutableTypes,
		EbpfEventContext:     pf.ebpfEventContext,
	}), swarm.WithID("traceAttacher"))

	pipeline, err := swi.Instance(ctx)
	if err != nil {
		return nil, fmt.Errorf("can't instantiate discovery.ProcessFinder pipeline: %w", err)
	}
	tracerEventsCh := tracerEvents.Subscribe(msg.SubscriberName("tracerEventsCh"))
	pipeline.Start(ctx, swarm.WithCancelTimeout(pf.cfg.ShutdownTimeout))
	pf.doneChan = pipeline.Done()
	return tracerEventsCh, nil
}

func (pf *ProcessFinder) Done() <-chan error {
	return pf.doneChan
}

// auxiliary functions to instantiate the go and non-go tracers on diverse steps of the
// discovery pipeline

// the common tracer group should get loaded for any tracer group, only once
func newCommonTracersGroup(cfg *obi.Config, metrics imetrics.Reporter, pidFilter ebpfcommon.ServiceFilter) []ebpf.Tracer {
	var tracers []ebpf.Tracer

	// Add tracers based on configuration

	// Enables tpinjector which handles context propagation via both HTTP headers (sk_msg) and TCP options (BPF_SOCK_OPS)
	if cfg.EBPF.ContextPropagation.HasHeaders() || cfg.EBPF.ContextPropagation.HasTCP() {
		tracers = append(tracers, tpinjector.New(cfg, pidFilter))
	}

	// Enables log enricher which handles trace-log correlation
	if cfg.EBPF.LogEnricher.Enabled() {
		logEnricher := logenricher.New(cfg, metrics)
		if logEnricher != nil {
			tracers = append(tracers, logEnricher)
		}
	}

	// Enables GPU tracer
	if cfg.EBPF.CudaInstrumentationEnabled() {
		tracers = append(tracers, gpuevent.New(pidFilter, cfg, metrics))
	}

	return tracers
}

func newGoTracersGroup(
	pidFilter ebpfcommon.ServiceFilter,
	cfg *obi.Config,
	metrics imetrics.Reporter,
	externalSpanExport bool,
) []ebpf.Tracer {
	return []ebpf.Tracer{gotracer.New(pidFilter, cfg, metrics, externalSpanExport)}
}

func newGenericTracersGroup(pidFilter ebpfcommon.ServiceFilter, cfg *obi.Config, metrics imetrics.Reporter) []ebpf.Tracer {
	return []ebpf.Tracer{generictracer.New(pidFilter, cfg, metrics)}
}
