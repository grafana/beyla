package components

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"text/template"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.19.0"
	"golang.org/x/sync/errgroup"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/cloud"
	"go.opentelemetry.io/obi/pkg/docker"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/connector"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	obiotel "go.opentelemetry.io/obi/pkg/export/otel"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/health"
	"go.opentelemetry.io/obi/pkg/kube"
	meta "go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/netolly/agent"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	statsagent "go.opentelemetry.io/obi/pkg/statsolly/agent"
	"go.opentelemetry.io/obi/pkg/transform"

	"github.com/grafana/beyla/v3/pkg/beyla"
	"github.com/grafana/beyla/v3/pkg/export/otel"
	"github.com/grafana/beyla/v3/pkg/internal/appolly"
	msg2 "github.com/grafana/beyla/v3/pkg/internal/helpers/msg"
	"github.com/grafana/beyla/v3/pkg/internal/pipe"
	"github.com/grafana/beyla/v3/pkg/webhook"
)

// Option overrides the context information that RunBeyla builds from the configuration.
type Option func(*global.ContextInfo)

// WithCriteriaUpdater lets updater refresh discovery and trace sampling in the application pipeline.
func WithCriteriaUpdater(updater *obiDiscover.CriteriaUpdater) Option {
	return func(info *global.ContextInfo) { info.CriteriaUpdates = updater.Updates() }
}

// RunBeyla runs the enabled pipelines in the foreground until they stop or the context is canceled.
func RunBeyla(ctx context.Context, cfg *beyla.Config, opts ...Option) error {
	normalizeConfig(cfg)

	ctxInfo, err := buildCommonContextInfo(ctx, cfg)
	if err != nil {
		return fmt.Errorf("can't build common context info: %w", err)
	}
	if ctxInfo.EBPFReverseDNS != nil {
		defer ctxInfo.EBPFReverseDNS.Close(cfg.ShutdownTimeout)
	}
	applyRunOptions(ctxInfo, opts)

	app := cfg.Enabled(beyla.FeatureAppO11y)
	net := cfg.Enabled(beyla.FeatureNetO11y)
	stats := cfg.Enabled(beyla.FeatureStatsO11y)
	gpu := cfg.GPUMetricsEnabled()
	webhookEnabled := cfg.Injector.Webhook.Enabled()

	processEvents := msg2.QueueFromConfig[exec.ProcessEvent](cfg.AsOBI(), "processEvents")

	// if one of nodes fail, the other should stop
	g, ctx := errgroup.WithContext(ctx)

	if gpu {
		startGPUMetrics(ctx, g, ctxInfo, cfg, processEvents)
	}

	startHealthCheck(ctx, g, cfg.HealthCheck)

	if app {
		g.Go(func() error {
			if err := setupAppO11y(ctx, ctxInfo, cfg, processEvents); err != nil {
				return fmt.Errorf("setupAppO11y: %w", err)
			}
			return nil
		})
	}

	if net {
		g.Go(func() error {
			if err := setupNetO11y(ctx, ctxInfo, cfg); err != nil {
				return fmt.Errorf("setupNetO11y: %w", err)
			}
			return nil
		})
	}

	if stats {
		g.Go(func() error {
			if err := setupStatsO11y(ctx, ctxInfo, cfg); err != nil {
				return fmt.Errorf("setupStatsO11y: %w", err)
			}
			return nil
		})
	}

	if webhookEnabled {
		g.Go(func() error {
			if err := setupWebhook(ctx, ctxInfo, cfg); err != nil {
				return fmt.Errorf("setupWebhook: %w", err)
			}
			return nil
		})
	}

	return g.Wait()
}

func applyRunOptions(ctxInfo *global.ContextInfo, opts []Option) {
	for _, opt := range opts {
		opt(ctxInfo)
	}
}

func startHealthCheck(ctx context.Context, g *errgroup.Group, cfg obi.HealthCheckConfig) {
	switch {
	case cfg.UnixSocketPath != "":
		g.Go(func() error {
			return health.ListenAndServeUDS(ctx, cfg.UnixSocketPath)
		})
	case cfg.Port != 0:
		g.Go(func() error {
			return health.ListenAndServe(ctx, cfg.Port)
		})
	}
}

// normalizeConfig normalizes user input to a common set of assumptions that are global to Beyla
func normalizeConfig(c *beyla.Config) {
	c.Attributes.Select.Normalize()
}

func setupAppO11y(ctx context.Context, ctxInfo *global.ContextInfo, config *beyla.Config, processEvents *msg.Queue[exec.ProcessEvent]) error {
	slog.Info("starting Beyla in Application Observability mode")

	instr, err := appolly.New(ctx, ctxInfo, config, processEvents)
	if err != nil {
		slog.Debug("can't create new instrumenter", "error", err)
		return fmt.Errorf("can't create new instrumenter: %w", err)
	}

	err = instr.FindAndInstrument(ctx)
	if err != nil {
		slog.Debug("can't find target process", "error", err)
		return fmt.Errorf("can't find target process: %w", err)
	}

	err = instr.ReadAndForward(ctx)
	if err != nil {
		slog.Debug("can't read and forward auto-instrumenter", "error", err)
		return fmt.Errorf("can't read and forward auto-instrumente: %w", err)
	}

	return nil
}

// startGPUMetrics instantiates the GPU metrics pipeline and runs it in g. It instantiates the
// pipeline before returning, so it is subscribed to processEvents before the app pipeline sends any.
func startGPUMetrics(ctx context.Context, g *errgroup.Group, ctxInfo *global.ContextInfo, cfg *beyla.Config, processEvents *msg.Queue[exec.ProcessEvent]) {
	slog.Info("starting Beyla GPU metrics")
	runner, err := pipe.BuildGPU(ctx, cfg, ctxInfo, processEvents)
	if err != nil {
		g.Go(func() error { return fmt.Errorf("instantiating GPU metrics pipeline: %w", err) })
		return
	}
	g.Go(func() error {
		runner.Start(ctx, swarm.WithCancelTimeout(cfg.ShutdownTimeout))
		return <-runner.Done()
	})
}

func setupNetO11y(ctx context.Context, ctxInfo *global.ContextInfo, cfg *beyla.Config) error {
	slog.Info("starting Beyla in Network metrics mode")
	flowsAgent, err := agent.FlowsAgent(ctxInfo, cfg.AsOBI())
	if err != nil {
		slog.Debug("can't start network metrics capture", "error", err)
		return fmt.Errorf("can't start network metrics capture: %w", err)
	}

	err = flowsAgent.Run(ctx)
	if err != nil {
		slog.Debug("can't run network metrics capture", "error", err)
		return fmt.Errorf("can't run network metrics capture: %w", err)
	}

	return nil
}

func setupStatsO11y(ctx context.Context, ctxInfo *global.ContextInfo, cfg *beyla.Config) error {
	slog.Info("starting Beyla in Stat metrics mode")
	sa, err := statsagent.StatsAgent(ctxInfo, cfg.AsOBI())
	if err != nil {
		slog.Debug("can't start stat metrics capture", "error", err)
		return fmt.Errorf("can't start stat metrics capture: %w", err)
	}

	err = sa.Run(ctx)
	if err != nil {
		slog.Debug("can't run stat metrics capture", "error", err)
		return fmt.Errorf("can't run stat metrics capture: %w", err)
	}

	return nil
}

func setupWebhook(ctx context.Context, ctxInfo *global.ContextInfo, cfg *beyla.Config) error {
	slog.Info("setting up SDK Injection controller")

	server, err := webhook.NewServer(ctx, cfg, ctxInfo)
	if err != nil {
		return fmt.Errorf("creating webhook server: %w", err)
	}
	if err := server.Start(ctx); err != nil {
		slog.Debug("webhook server stopped", "error", err)
		return fmt.Errorf("webhook server error: %w", err)
	}

	return nil
}

func buildServiceNameTemplate(config *beyla.Config) (*template.Template, error) {
	var templ *template.Template

	if config.Attributes.Kubernetes.ServiceNameTemplate != "" {
		var err error

		templ, err = template.New("serviceNameTemplate").Parse(config.Attributes.Kubernetes.ServiceNameTemplate)
		if err != nil {
			return nil, fmt.Errorf("unable to parse service name template: %w", err)
		}
	}

	return templ, nil
}

func internalMetrics(
	ctx context.Context,
	config *beyla.Config,
	ctxInfo *global.ContextInfo,
	promMgr *connector.PrometheusManager,
) (imetrics.Reporter, error) {
	switch {
	case config.InternalMetrics.Exporter == imetrics.InternalMetricsExporterOTEL:
		slog.Debug("reporting internal metrics as OpenTelemetry")
		return obiotel.NewInternalMetricsReporter(ctx, ctxInfo, &config.OTELMetrics, &config.InternalMetrics)
	case config.InternalMetrics.Exporter == imetrics.InternalMetricsExporterPrometheus || config.InternalMetrics.Prometheus.Port != 0:
		slog.Debug("reporting internal metrics as Prometheus")
		metrics := imetrics.NewPrometheusReporter(&config.InternalMetrics, promMgr, nil)
		// Prometheus manager also has its own internal metrics, so we need to pass the imetrics reporter
		// TODO: remove this dependency cycle and let prommgr to create and return the PrometheusReporter
		promMgr.InstrumentWith(metrics)
		return metrics, nil
	default:
		slog.Debug("not reporting internal metrics")
		return imetrics.NoopReporter{}, nil
	}
}

// BuildContextInfo populates some globally shared components and properties
// from the user-provided configuration
// nolint:cyclop
func buildCommonContextInfo(
	ctx context.Context, config *beyla.Config,
) (*global.ContextInfo, error) {
	// merging deprecated resource labels definition for backwards compatibility
	resourceLabels := config.Attributes.Kubernetes.ResourceLabels
	if resourceLabels == nil {
		resourceLabels = map[string][]string{}
	}
	showDeprecation := sync.OnceFunc(func() {
		slog.Warn("The meta_source_labels (BEYLA_KUBE_META_SOURCE_LABEL_* environment variables) is deprecated." +
			" Check the documentation for more information about replacing it by the resource_labels kubernetes" +
			" YAML property")
	})
	if svc := config.Attributes.Kubernetes.MetaSourceLabels.ServiceName; svc != "" {
		resourceLabels["service.name"] = append([]string{svc}, resourceLabels["service.name"]...)
		showDeprecation()
	}
	if ns := config.Attributes.Kubernetes.MetaSourceLabels.ServiceNamespace; ns != "" {
		resourceLabels["service.namespace"] = append([]string{ns}, resourceLabels["service.namespace"]...)
		showDeprecation()
	}

	templ, err := buildServiceNameTemplate(config)
	if err != nil {
		return nil, err
	}

	obiCfg := config.AsOBI()
	promMgr := &connector.PrometheusManager{}
	ctxInfo := &global.ContextInfo{
		Prometheus:              promMgr,
		OTELMetricsExporter:     &otelcfg.MetricsExporterInstancer{Cfg: &obiCfg.OTELMetrics},
		ExtraResourceAttributes: []attribute.KeyValue{semconv.OTelScopeName(otel.ReporterName)},
		OverrideAppExportQueue:  msg2.QueueFromConfig[[]request.Span](obiCfg, "overriddenAppExportQueue"),
		EBPFReverseDNS:          global.NewEBPFReverseDNS(ctx, &obiCfg.EBPF, &obiCfg.NetworkFlows.ReverseDNS, &obiCfg.Stats.ReverseDNS),
		CriteriaUpdates:         config.CriteriaUpdates(),
	}
	ctxInfo.ExternalSpanExport = ctxInfo.OverrideAppExportQueue != nil

	// Node metadata must be resolved before the internal-metrics reporter is
	// created, so the reporter's OTLP resource carries host metadata (host.id,
	// etc.). The kube informer is created first — NewNodeMeta reads it but not
	// its metrics reporter — and the reporter is wired back in afterwards.
	ctxInfo.K8sInformer = kube.NewMetadataProvider(kubernetesMetadataConfig(config, resourceLabels, templ), imetrics.NoopReporter{})

	ctxInfo.NodeMeta = meta.NewNodeMetaWithDetectors(
		ctx,
		config.Attributes.HostID.Override,
		ctxInfo.K8sInformer,
		config.ResourceDetectors,
		config.Attributes.MetadataRetry,
	)

	ctxInfo.Metrics, err = internalMetrics(ctx, config, ctxInfo, promMgr)
	if err != nil {
		return nil, fmt.Errorf("can't create internal metrics: %w", err)
	}
	ctxInfo.K8sInformer.SetInternalMetrics(ctxInfo.Metrics)

	ctxInfo.DockerMetadata = docker.NewStore()
	if !ctxInfo.K8sInformer.IsKubeEnabled() {
		ctxInfo.DockerMetadata.Start(ctx)
	}

	if config.NameResolver != nil {
		ctxInfo.CloudMetaInventory = cloud.NewInventory(transform.CloudMetadataRefreshersWithConfig(
			ctx, &ctxInfo.NodeMeta, config.AsOBI().NameResolver, config.CloudMetadata,
		))
	}

	attributeGroups(config, ctxInfo)

	return ctxInfo, nil
}

func kubernetesMetadataConfig(config *beyla.Config, resourceLabels kube.ResourceLabels, templ *template.Template) kube.MetadataConfig {
	return kube.MetadataConfig{
		Enable:                   config.Attributes.Kubernetes.Enable,
		KubeConfigPath:           config.Attributes.Kubernetes.KubeconfigPath,
		SyncTimeout:              config.Attributes.Kubernetes.InformersSyncTimeout,
		ReconnectInitialInterval: config.Attributes.Kubernetes.ReconnectInitialInterval,
		ResyncPeriod:             config.Attributes.Kubernetes.InformersResyncPeriod,
		DisabledInformers:        config.Attributes.Kubernetes.DisableInformers,
		MetaCacheAddr:            config.Attributes.Kubernetes.MetaCacheAddress,
		MetaCacheTLS:             config.Attributes.Kubernetes.MetaCacheTLS,
		ResourceLabels:           resourceLabels,
		RestrictLocalNode:        config.Attributes.Kubernetes.MetaRestrictLocalNode,
		ServiceNameTemplate:      templ,
	}
}

// attributeGroups specifies, based in the provided configuration, which groups of attributes
// need to be enabled by default for the diverse metrics
func attributeGroups(config *beyla.Config, ctxInfo *global.ContextInfo) {
	if ctxInfo.K8sInformer.IsKubeEnabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupKubernetes)
	} else if ctxInfo.DockerMetadata.IsEnabled(context.Background()) {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupContainer)
	}
	if config.Routes != nil {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupHTTPRoutes)
	}
	if config.NetworkFlows.Deduper == flowdef.DeduperNone {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupNetIfaceDirection)
	}
	if config.NetworkFlows.CIDRs.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupNetCIDR)
	}
	if config.Stats.CIDRs.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupStatsCIDR)
	}
	if config.NetworkFlows.GeoIP.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupNetGeoIP)
	}
	if config.Stats.GeoIP.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupStatsGeoIP)
	}
}
