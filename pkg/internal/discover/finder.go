package discover

import (
	"context"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/appolly/traces"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"

	"github.com/grafana/beyla/v3/pkg/beyla"
	"github.com/grafana/beyla/v3/pkg/export/otel"
	"github.com/grafana/beyla/v3/pkg/export/prom"
	"github.com/grafana/beyla/v3/pkg/internal/ebpf/surveywatcher"
	msg2 "github.com/grafana/beyla/v3/pkg/internal/helpers/msg"
)

type ProcessFinder struct {
	cfg              *beyla.Config
	ctxInfo          *global.ContextInfo
	ebpfEventContext *ebpfcommon.EBPFEventContext
	obiProcessFinder *obiDiscover.ProcessFinder
}

func NewProcessFinder(
	cfg *beyla.Config,
	ctxInfo *global.ContextInfo,
	tracesInput *msg.Queue[[]request.Span],
	runtimeMetrics *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot],
	ebpfEventContext *ebpfcommon.EBPFEventContext) *ProcessFinder {
	return &ProcessFinder{
		cfg: cfg, ctxInfo: ctxInfo,
		ebpfEventContext: ebpfEventContext,
		obiProcessFinder: obiDiscover.NewProcessFinder(cfg.AsOBI(), ctxInfo, tracesInput, runtimeMetrics, ebpfEventContext),
	}
}

func (pf *ProcessFinder) startSuveyPipeline(ctx context.Context) (<-chan obiDiscover.Event[*ebpf.Instrumentable], error) {
	swi := swarm.Instancer{}
	sockets := pf.connectSocketWatcher(&swi)
	processEvents := msg2.QueueFromConfig[[]obiDiscover.Event[obiDiscover.ProcessAttrs]](
		pf.cfg.AsOBI(), "processEvents")

	obiCfg := pf.cfg.AsOBI()

	// mirrors OBI's discover.ProcessFinder.Start: when criteria updates are enabled, the watcher
	// takes its criteria from the update holder and re-scans whenever they change.
	criteriaUpdates := pf.ctxInfo.CriteriaUpdates
	findingCriteria := obiDiscover.FindingCriteria(obiCfg)
	var rescan obiDiscover.ProcessWatcherRescan
	if criteriaUpdates != nil {
		findingCriteria, _ = criteriaUpdates.Current()
		rescan.TargetsChanged = criteriaUpdates.Changed()
	}

	swi.Add(swarm.DirectInstance(obiDiscover.ProcessWatcherFunc(
		obiCfg, pf.ebpfEventContext, processEvents, findingCriteria, rescan)),
		swarm.WithID("ProcessWatcher"))

	enrichedProcessEvents := msg2.QueueFromConfig[[]obiDiscover.Event[obiDiscover.ProcessAttrs]](
		pf.cfg.AsOBI(), "enrichedProcessEvents")

	swi.Add(obiDiscover.WatcherKubeEnricherProvider(pf.ctxInfo.K8sInformer, processEvents, enrichedProcessEvents),
		swarm.WithID("WatcherKubeEnricher"))

	pf.connectSurveySubPipeline(ctx, &swi, enrichedProcessEvents, sockets)

	pipeline, err := swi.Instance(ctx)

	if err != nil {
		return nil, fmt.Errorf("can't instantiate obiDiscovery.ProcessFinder pipeline: %w", err)
	}

	log := slog.With("component", "discovery.ProcessFinder")
	log.Debug("starting survey mode pipeline")

	pipeline.Start(ctx)

	return nil, nil
}

// Start the ProcessFinder pipeline in background. It returns a channel where each new obiDiscovered
// ebpf.ProcessTracer will be notified.
func (pf *ProcessFinder) startMixedPipeline(ctx context.Context) (<-chan obiDiscover.Event[*ebpf.Instrumentable], error) {

	enrichedProcessEvents := msg2.QueueFromConfig[[]obiDiscover.Event[obiDiscover.ProcessAttrs]](
		pf.cfg.AsOBI(), "enrichedProcessEvents")
	swi := swarm.Instancer{}
	sockets := pf.connectSocketWatcher(&swi)
	obiPFStart := make(chan (<-chan obiDiscover.Event[*ebpf.Instrumentable]), 1)
	pf.connectSurveySubPipeline(ctx, &swi, enrichedProcessEvents, sockets)
	var opts []obiDiscover.ProcessFinderStartOpt

	var identity *identityCriteria
	cfg := pf.cfg.AsOBI()
	rules := ruleSet{include: obiDiscover.FindingCriteria(cfg), exclude: obiDiscover.ExcludingCriteria(cfg)}
	if pf.cfg.Discovery.InstrumentAllLocal {
		selector := pf.cfg.LocalPIDSelector()
		rules.include = localSocketCriteria()

		var updates *services.CriteriaUpdates
		if rules.usesIdentity() {
			updates = services.NewCriteriaUpdatesWithSampler(rules.include, rules.exclude, nil)
			identity = newIdentityCriteria(rules, nil, updates)
		}

		pf.connectInstrumentAllLocal(&swi, enrichedProcessEvents, sockets, selector, rules, updates)
		opts = append(opts, obiDiscover.WithDynamicSelector(selector))
	} else if rules.usesIdentity() || pf.ctxInfo.CriteriaUpdates != nil {
		// Config reloads retain the declarative predicates. Only this finder's
		// matcher receives the PID-qualified snapshots.
		configUpdates := pf.ctxInfo.CriteriaUpdates
		if configUpdates != nil {
			rules.include, rules.exclude = configUpdates.Current()
		}

		updater := obiDiscover.NewCriteriaUpdater(cfg)
		identity = newIdentityCriteria(rules, configUpdates, updater.Updates())
		opts = append(opts, obiDiscover.WithCriteriaUpdater(updater))
	}

	if identity != nil {
		// Follow the existing watcher, including processes that have never opened a socket.
		// In Kubernetes the enricher supplies the container name once the pod is known.
		anyName := services.NewGlob("*")
		candidates := &services.GlobAttributes{Path: anyName}
		if pf.ctxInfo.K8sInformer.IsKubeEnabled() {
			candidates = &services.GlobAttributes{Metadata: services.MetadataGlobMap{services.AttrContainerName: &anyName}}
		}
		processes := msg2.QueueFromConfig[[]surveyMatch](cfg, "identityProcesses")
		swi.Add(criteriaMatcherProvider(ruleSet{include: []services.Selector{candidates}}, enrichedProcessEvents, processes, nil))
		if err := pf.connectServiceIdentity(ctx, &swi, identity, processes); err != nil {
			return nil, err
		}
	}

	opts = append(opts, obiDiscover.WithEnrichedProcessEvents(enrichedProcessEvents))

	// runs the OBI's process finder pipeline in a subnode, and listens for the enriched process events
	// to connect there the Beyla survey pipeline
	swi.Add(func(ctx context.Context) (swarm.RunFunc, error) {
		instrumentableEvents, err := pf.obiProcessFinder.Start(ctx, opts...)
		if err != nil {
			return nil, err
		}
		obiPFStart <- instrumentableEvents
		return func(_ context.Context) {
			<-pf.obiProcessFinder.Done() //nolint:errcheck // The pipeline's shutdown result is intentionally ignored.
		}, err
	}, swarm.WithID("OBIProcessFinderSubPipeline"))

	pipeline, err := swi.Instance(ctx)
	if err != nil {
		return nil, fmt.Errorf("can't instantiate obiDiscovery.ProcessFinder pipeline: %w", err)
	}
	log := slog.With("component", "discovery.ProcessFinder")
	log.Debug("waiting for OBI internal ProcessFinder instantiator to return the tracer's channel")
	tracerEventsCh := <-obiPFStart
	log.Debug("starting OBI internal ProcessFinder pipeline")
	pipeline.Start(ctx)
	return tracerEventsCh, nil
}

func (pf *ProcessFinder) Start(ctx context.Context) (<-chan obiDiscover.Event[*ebpf.Instrumentable], error) {
	if pf.IsInstrumentationEnabled() {
		return pf.startMixedPipeline(ctx)
	}

	return pf.startSuveyPipeline(ctx)
}

func (pf *ProcessFinder) IsInstrumentationEnabled() bool {
	return pf.cfg.InstrumentationEnabled()
}

// connects the survey sub-pipeline to the pipe of kube enriched events, and forwards
// survey_info metrics from there
func (pf *ProcessFinder) connectSurveySubPipeline(ctx context.Context, swi *swarm.Instancer, kubeEnrichedEvents *msg.Queue[[]obiDiscover.Event[obiDiscover.ProcessAttrs]], sockets *msg.Queue[surveywatcher.Snapshot]) {
	if !pf.cfg.Discovery.SurveyEnabled() {
		return
	}
	obiCfg := pf.cfg.AsOBI()

	surveyFilteredEvents := msg2.QueueFromConfig[[]obiDiscover.Event[obiDiscover.ProcessMatch]](
		pf.cfg.AsOBI(), "surveyFilteredEvents")
	swi.Add(SurveyCriteriaMatcherProvider(pf.cfg, kubeEnrichedEvents, surveyFilteredEvents),
		swarm.WithID("SurveyCriteriaMatcherProvider"))

	// Socket apps can't always be discovered right away, so we end up filtering them later.
	// Essentially, an application can use sockets, but at the time Beyla discovers it, no
	// sockets are opened yet, it may open one later. We block the unmatched PIDs here and
	// we let them go later once we have found a socket on them.
	if pf.cfg.Discovery.Survey.SocketAppsEnabled() {
		socketEvents := msg2.QueueFromConfig[[]obiDiscover.Event[obiDiscover.ProcessMatch]](
			obiCfg, "surveySocketEvents")
		swi.Add(surveySocketFilterProvider(obiCfg, sockets, surveyFilteredEvents, socketEvents),
			swarm.WithID("SurveySocketFilter"))
		surveyFilteredEvents = socketEvents
	}

	surveyExecutables := msg2.QueueFromConfig[[]obiDiscover.Event[ebpf.Instrumentable]](
		pf.cfg.AsOBI(), "surveyExecutables")
	swi.Add(obiDiscover.ExecTyperProvider(obiCfg, pf.ctxInfo.Metrics, pf.ctxInfo.K8sInformer, surveyFilteredEvents, surveyExecutables),
		swarm.WithID("SurveyExecTyperProvider"))

	surveyExecutableTypes := msg2.QueueFromConfig[[]obiDiscover.Event[ebpf.Instrumentable]](
		pf.cfg.AsOBI(), "surveyExecutableTypes")
	swi.Add(obiDiscover.ContainerStoreUpdaterProvider(pf.ctxInfo.K8sInformer, surveyExecutables, surveyExecutableTypes),
		swarm.WithID("SurveyContainerStoreUpdaterProvider"))

	surveyEvents := msg2.QueueFromConfig[exec.ProcessEvent](
		pf.cfg.AsOBI(), "surveyEvents")
	swi.Add(SurveyEventGenerator(&pf.cfg.Attributes.Kubernetes, pf.ctxInfo.K8sInformer, obiCfg.ResourceDetectors, &obiCfg.Discovery, surveyExecutableTypes, surveyEvents),
		swarm.WithID("SurveyEventGenerator"))
	if !pf.ctxInfo.K8sInformer.IsKubeEnabled() {
		hostEvents := msg2.QueueFromConfig[exec.ProcessEvent](obiCfg, "surveyHostEvents")
		swi.Add(traces.HostProcessEventDecoratorProvider(&obiCfg.Attributes.InstanceID, surveyEvents, hostEvents),
			swarm.WithID("SurveyHostProcessEventDecorator"))
		surveyEvents = hostEvents
	}

	swi.Add(otel.SurveyInfoMetrics(pf.ctxInfo, &pf.cfg.OTELMetrics, pf.cfg.Discovery.SurveyRetention, surveyEvents),
		swarm.WithID("SurveyInfoMetrics"))
	swi.Add(prom.SurveyPrometheusEndpoint(ctx, pf.ctxInfo, &pf.cfg.Prometheus, pf.cfg.Discovery.SurveyRetention, surveyEvents),
		swarm.WithID("SurveyPrometheusEndpoint"))
}
