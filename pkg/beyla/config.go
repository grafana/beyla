package beyla

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"time"

	otelconsumer "go.opentelemetry.io/collector/consumer"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	obicfg "go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/tcmanager"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/debug"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/filter"
	obimeta "go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/transform"

	botel "github.com/grafana/beyla/v3/pkg/export/otel"
	"github.com/grafana/beyla/v3/pkg/export/otel/bexport"
	"github.com/grafana/beyla/v3/pkg/export/otel/spanscfg"
	maps2 "github.com/grafana/beyla/v3/pkg/internal/helpers/maps"
	"github.com/grafana/beyla/v3/pkg/internal/infraolly/process"
	servicesextra "github.com/grafana/beyla/v3/pkg/services"
	"github.com/grafana/beyla/v3/pkg/webhook/configmap"
)

const ReporterLRUSize = 256

// Features that can be enabled in Beyla (can be at the same time): App O11y and/or Net O11y
type Feature uint

const (
	FeatureAppO11y = Feature(1 << iota)
	FeatureNetO11y
	FeatureStatsO11y
)

// DefaultConfig loads OBI's default configuration, and converts it to Beyla's Config type,
// overriding here any value that differs from the OBI defaults
func DefaultConfig() *Config {
	def := FromOBI(&obi.DefaultConfig)
	def.Routes = def.Routes.Clone()
	def.Attributes.Kubernetes.ResourceLabels = maps.Clone(def.Attributes.Kubernetes.ResourceLabels)
	def.Grafana = botel.GrafanaConfig{
		OTLP: botel.GrafanaOTLP{
			// by default we will only submit traces, assuming span2metrics will do the metrics conversion
			Submit: []string{"traces"},
		},
	}
	def.Processes = process.CollectConfig{
		RunMode:  process.RunModePrivileged,
		Interval: 5 * time.Second,
	}
	def.Discovery.DefaultExcludeServices = servicesextra.DefaultExcludeServices
	def.Discovery.DefaultExcludeInstrument = servicesextra.DefaultExcludeInstrument
	def.Discovery.InferGoServiceNamespace = true
	def.Discovery.InferJavaServiceNamespace = true
	def.Java.Timeout = 45 * time.Second
	def.Rust.Enabled = true
	// Resolve DNS metrics through Kubernetes metadata and reverse DNS without
	// issuing active DNS queries by default.
	def.NameResolver.Sources = []transform.Source{transform.SourceK8s, transform.SourceRDNS}

	def.Injector.EnabledSDKs = []servicesextra.InstrumentableType{
		{InstrumentableType: svc.InstrumentableJava},
		{InstrumentableType: svc.InstrumentableDotnet},
		{InstrumentableType: svc.InstrumentableNodejs},
		{InstrumentableType: svc.InstrumentablePython},
		{InstrumentableType: svc.InstrumentableRuby},
	}

	def.Routes.Unmatch = transform.UnmatchLowCardinality

	return def
}

// overrideOBIV2Defaults copies Beyla defaults into the global config that OBI's
// v2 loader and config migration command use before applying user settings.
func overrideOBIV2Defaults() {
	def := DefaultConfig()
	obi.DefaultConfig.Java.Timeout = def.Java.Timeout
	obi.DefaultConfig.Rust.Enabled = def.Rust.Enabled
	obi.DefaultConfig.Discovery.InferGoServiceNamespace = def.Discovery.InferGoServiceNamespace
	obi.DefaultConfig.Discovery.InferJavaServiceNamespace = def.Discovery.InferJavaServiceNamespace
}

type Config struct {
	EBPF obicfg.EBPFTracer `yaml:"ebpf"`

	// NetworkFlows configuration for Network Observability feature
	NetworkFlows obi.NetworkConfig `yaml:"network"`
	// Stats configuration for Stats Observability feature
	Stats obi.StatsConfig `yaml:"stats"`

	// Grafana overrides some values of the otel.MetricsConfig and otel.TracesConfig below
	// for a simpler submission of OTEL metrics to Grafana Cloud
	Grafana botel.GrafanaConfig `yaml:"grafana"`

	Filters filter.AttributesConfig `yaml:"filter"`

	Attributes    Attributes                    `yaml:"attributes"`
	CloudMetadata transform.CloudMetadataConfig `yaml:"cloud_metadata"`

	// ResourceDetectors selects the detectors of the host, cloud, and cluster metadata shared by
	// the instrumented services, for example aws.ec2, aws.ecs, azure.vm, or gcp. When unset,
	// automatic detection applies. An empty list disables the optional detection.
	ResourceDetectors obimeta.ResourceDetectors `yaml:"resource_detectors" env:"BEYLA_RESOURCE_DETECTORS" envSeparator:","`

	GPUDevices obicfg.GPUDeviceMetrics `yaml:"-" env:"-"`

	PeerMetadata PeerMetadataConfig `yaml:"peer_metadata"`
	// Routes is an optional node. If not set, data will be directly forwarded to exporters.
	Routes       *transform.RoutesConfig `yaml:"routes"`
	NameResolver *NameResolverConfig     `yaml:"name_resolver"`
	OTELMetrics  otelcfg.MetricsConfig   `yaml:"otel_metrics_export"`
	Traces       otelcfg.TracesConfig    `yaml:"otel_traces_export"`
	// Same as the otel_traces_export option, except all environment variables
	// are prefixed with BEYLA_GRAFANA_AI_
	SigilExport  otelcfg.TracesConfig       `yaml:"sigil_export" envPrefix:"BEYLA_GRAFANA_AI_"`
	Metrics      perapp.GlobalMetricsConfig `yaml:"metrics"`
	Prometheus   prom.PrometheusConfig      `yaml:"prometheus_export"`
	TracePrinter debug.TracePrinter         `yaml:"trace_printer" env:"BEYLA_TRACE_PRINTER"`

	Exceptions ExceptionsConfig `yaml:"exceptions"`
	Logs       LogsConfig       `yaml:"otel_logs_export"`

	// Exec allows selecting the instrumented executable whose complete path contains the Exec value.
	//
	// Deprecated: Use BEYLA_AUTO_TARGET_EXE
	Exec services.RegexpAttr `yaml:"executable_name" env:"BEYLA_EXECUTABLE_NAME"`

	// AutoTargetExe selects the executable to instrument matching a Glob against the executable path.
	// To set this value via YAML, use discovery > instrument.
	// It also accepts BEYLA_AUTO_TARGET_EXE for compatibility with opentelemetry-go-instrumentation
	AutoTargetExe services.GlobAttr `env:"BEYLA_AUTO_TARGET_EXE,expand" envDefault:"${OTEL_GO_AUTO_TARGET_EXE}"`

	// AutoTargetLanguage selects the executable to instrument matching a Glob of chosen languages.
	// To set this value via YAML, use discovery > instrument.
	AutoTargetLanguage services.GlobAttr `env:"BEYLA_AUTO_TARGET_LANGUAGE"`

	// TargetPIDs selects processes by PID for instrumentation. When non-empty, only these PIDs are
	// instrumented. Accepts YAML list (target_pids: [1234, 5678]), single number, or env
	// BEYLA_TARGET_PID=1234,5678. Alternative to Exec or AutoTargetExe when PIDs are known.
	TargetPIDs services.IntEnum `yaml:"target_pids" env:"BEYLA_TARGET_PID"`

	// Port allows selecting the instrumented executable that owns the Port value. If this value is set (and
	// different to zero), the value of the Exec property won't take effect.
	// It's important to emphasize that if your process opens multiple HTTP/GRPC ports, the auto-instrumenter
	// will instrument all the service calls in all the ports, not only the port specified here.
	Port services.IntEnum `yaml:"open_port" env:"BEYLA_OPEN_PORT"`

	// ServiceName is taken from either BEYLA_SERVICE_NAME env var or OTEL_SERVICE_NAME (for OTEL spec compatibility)
	// Using env and envDefault is a trick to get the value either from one of either variables.
	//
	// Deprecated: Service name should be set in the instrumentation target (env vars, kube metadata...)
	// as this is a reminiscence of past times when we only supported one executable per instance.
	ServiceName string `yaml:"service_name" env:"OTEL_SERVICE_NAME,expand" envDefault:"${BEYLA_SERVICE_NAME}"`
	// Deprecated: Service namespace should be set in the instrumentation target (env vars, kube metadata...)
	// as this is a reminiscence of past times when we only supported one executable per instance.
	ServiceNamespace string `yaml:"service_namespace" env:"BEYLA_SERVICE_NAMESPACE"`

	// Discovery configuration
	Discovery servicesextra.BeylaDiscoveryConfig `yaml:"discovery"`

	Rust RustConfig `yaml:"rust"`

	LogLevel  string        `yaml:"log_level"  env:"BEYLA_LOG_LEVEL"`
	LogFormat obi.LogFormat `yaml:"log_format" env:"BEYLA_LOG_FORMAT"`

	// Timeout for a graceful shutdown
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout" env:"BEYLA_SHUTDOWN_TIMEOUT"`

	// Check for required system capabilities and bail if they are not
	// present. If set to 'false', Beyla will still print a list of missing
	// capabilities, but the execution will continue
	EnforceSysCaps bool `yaml:"enforce_sys_caps" env:"BEYLA_ENFORCE_SYS_CAPS"`

	// From this comment, the properties below will remain undocumented, as they
	// are useful for development purposes. They might be helpful for customer support.

	ChannelBufferLen        int                            `yaml:"channel_buffer_len" env:"BEYLA_CHANNEL_BUFFER_LEN"`
	ChannelSendTimeout      time.Duration                  `yaml:"channel_send_timeout" env:"BEYLA_CHANNEL_SEND_TIMEOUT"`
	ChannelSendTimeoutPanic bool                           `yaml:"channel_send_timeout_panic" env:"BEYLA_CHANNEL_SEND_TIMEOUT_PANIC"`
	ProfilePort             int                            `yaml:"profile_port" env:"BEYLA_PROFILE_PORT"`
	InternalMetrics         imetrics.InternalMetricsConfig `yaml:"internal_metrics"`

	// Processes metrics for application. They will be only enabled if there is a metrics exporter enabled,
	// "application_process" features are enabled
	Processes process.CollectConfig `yaml:"processes"`

	// Grafana Alloy specific configuration
	TracesReceiver TracesReceiverConfig `yaml:"-"`

	// LogConfig enables the logging of the configuration on startup.
	LogConfig obi.LogConfigOption `yaml:"log_config" env:"BEYLA_LOG_CONFIG"`

	NodeJS obi.NodeJSConfig `yaml:"nodejs"`

	Java obi.JavaConfig `yaml:"javaagent"`

	// Topology enables extra topology-related features, such as inter-cluster connection spans.
	Topology spanscfg.Topology `yaml:"topology"`

	// Experimental support for OpenTelemetry SDK injection, by using the OpenTelemetry Injector
	// WARNING: This is purely experimental and undocumented feature and can be removed in the future without warning.
	Injector SDKInject `yaml:"injector"`

	HealthCheck obi.HealthCheckConfig `yaml:"health_check"`

	JVMRuntimeMetrics    obi.JVMRuntimeMetricsConfig    `yaml:"jvm_runtime_metrics"`
	DotnetRuntimeMetrics obi.DotnetRuntimeMetricsConfig `yaml:"dotnet_runtime_metrics"`

	// cached equivalent for the OBI conversion
	obi *obi.Config `yaml:"-"`

	localPIDSelector *discover.DynamicSelector

	// Set from a config v2 document. Unexported so Convert ignores them.
	v2ProtocolSelection *instrumentations.InstrumentationSelection
	criteriaUpdates     *services.CriteriaUpdates
}

// RustConfig controls optional Rust Tokio task tracking.
type RustConfig struct {
	Enabled bool `yaml:"enabled" env:"BEYLA_RUST_ENABLED"`
}

// SetLocalPIDSelector supplies the process selector for instrument_all_local before startup.
func (c *Config) SetLocalPIDSelector(selector *discover.DynamicSelector) {
	c.localPIDSelector = selector
}

// LocalPIDSelector returns the selector for this run of instrument_all_local.
func (c *Config) LocalPIDSelector() *discover.DynamicSelector {
	if c.localPIDSelector != nil {
		return c.localPIDSelector
	}
	return discover.NewDynamicSelector()
}

// SetV2Runtime records the protocol-metric selection and, when application
// discovery is active, the discovery criteria for a config v2 document.
func (c *Config) SetV2Runtime(selection instrumentations.InstrumentationSelection, updater *discover.CriteriaUpdater) {
	c.v2ProtocolSelection = &selection
	if updater != nil {
		c.criteriaUpdates = updater.Updates()
	}
}

// V2ProtocolSelection returns the v2 instrumentation selection, or nil for a v1 document.
func (c *Config) V2ProtocolSelection() *instrumentations.InstrumentationSelection {
	return c.v2ProtocolSelection
}

// CriteriaUpdates returns discovery criteria that can be replaced without a restart.
func (c *Config) CriteriaUpdates() *services.CriteriaUpdates {
	return c.criteriaUpdates
}

// ExceptionsEnabled reports whether any selected workload can request capture.
func (c *Config) ExceptionsEnabled() bool {
	defaults := c.Exceptions.obi()
	if defaults.Enabled {
		return true
	}
	for i := range c.Discovery.Instrument {
		if c.Discovery.Instrument[i].Exceptions.Resolve(defaults).Enabled {
			return true
		}
	}
	for i := range c.Discovery.Services {
		if c.Discovery.Services[i].Exceptions.Resolve(defaults).Enabled {
			return true
		}
	}
	return false
}

type Consumer interface {
	otelconsumer.Traces
}

type TracesReceiverConfig struct {
	Traces           []Consumer
	Sampler          services.SamplerConfig             `yaml:"sampler"`
	Instrumentations []instrumentations.Instrumentation `yaml:"instrumentations" env:"BEYLA_OTEL_TRACES_INSTRUMENTATIONS" envSeparator:","`
}

func (t TracesReceiverConfig) Enabled() bool {
	return len(t.Traces) > 0
}

// Attributes configures the decoration of some extra attributes that will be
// added to each span
type Attributes struct {
	Kubernetes           transform.KubernetesDecorator `yaml:"kubernetes"`
	InstanceID           obicfg.InstanceIDConfig       `yaml:"instance_id"`
	Select               attributes.Selection          `yaml:"select"`
	HostID               HostIDConfig                  `yaml:"host_id"`
	ExtraGroupAttributes map[string][]attr.Name        `yaml:"extra_group_attributes"`
	MetadataRetry        obimeta.RetryConfig           `yaml:"metadata_retry"`

	// RenameUnresolvedHosts will replace HostName and PeerName attributes when they are empty or contain
	// unresolved IP addresses to reduce cardinality.
	// Set this value to the empty string to disable this feature.
	RenameUnresolvedHosts         string `yaml:"rename_unresolved_hosts" env:"BEYLA_RENAME_UNRESOLVED_HOSTS"`
	RenameUnresolvedHostsOutgoing string `yaml:"rename_unresolved_hosts_outgoing" env:"BEYLA_RENAME_UNRESOLVED_HOSTS_OUTGOING"`
	RenameUnresolvedHostsIncoming string `yaml:"rename_unresolved_hosts_incoming" env:"BEYLA_RENAME_UNRESOLVED_HOSTS_INCOMING"`

	// MetricSpanNameAggregationLimit works PER SERVICE and only relates to span_metrics.
	// When the span_name cardinality surpasses this limit, the span_name will be reported as AGGREGATED.
	// If the value <= 0, it is disabled.
	MetricSpanNameAggregationLimit int `yaml:"metric_span_names_limit" env:"BEYLA_METRIC_SPAN_NAMES_LIMIT"`

	// DstNamesPerSource bounds the dst.name values of each source in the network and stats metrics.
	// If the value <= 0, it is disabled.
	DstNamesPerSource int `yaml:"dst_names_per_source" env:"BEYLA_DST_NAMES_PER_SOURCE"`

	// SensitiveQueryParams controls which query-parameter keys are redacted in url.full and url.query.
	SensitiveQueryParams attributes.SensitiveQueryParamsConfig `yaml:"sensitive_query_params"`

	// SanitizeSQLQueryText redacts SQL statement text.
	SanitizeSQLQueryText bool `yaml:"sanitize_sql_query_text" env:"BEYLA_SANITIZE_SQL_QUERY_TEXT"`
}

type HostIDConfig struct {
	// Override allows overriding the reported host.id in Beyla
	Override string `yaml:"override" env:"BEYLA_HOST_ID"`
}

// OpenTelemetry SDK injection for Kubernetes
// WARNING:
// This option is experimental, undocumented and might be removed in the future without warning.
// For SDK instrumentation on Kubernetes, use the OpenTelemetry Operator instead.
type SDKInject struct {
	// OTel SDK instrumentation criteria
	Instrument services.GlobDefinitionCriteria `yaml:"instrument"`
	// ExcludeInstrument lists selectors whose matching pods are excluded from SDK
	// instrumentation, even when they also match Instrument. Exclusion always wins,
	// mirroring discovery.exclude_instrument.
	ExcludeInstrument services.GlobDefinitionCriteria `yaml:"exclude_instrument"`
	// Override for the tracing endpoint, in case Beyla isn't configured to export traces
	Endpoint string           `yaml:"exporter_otlp_endpoint"`
	Protocol otelcfg.Protocol `yaml:"exporter_otlp_protocol"`
	// Webhook configuration for a mutating admission controller
	Webhook WebhookConfig `yaml:"webhook"`
	// OCI image version to inject
	ImageVersion string `yaml:"image_version"`
	// Default sampler configuration for SDK instrumentation
	// This is used when no sampler is specified in the selector
	DefaultSampler *services.SamplerConfig `yaml:"trace_sampler"`
	// Propagators configuration for SDK instrumentation
	// Common values: tracecontext, baggage, b3, b3multi, jaeger, xray
	Propagators []string `yaml:"trace_propagators"`
	// Export configuration for SDK instrumentation
	// Controls which signals (traces, metrics, logs) should be exported from injected SDKs
	ExportedSignals configmap.SDKExportedSignals `yaml:"otel_exported_signals"`
	// Resource attributes related settings
	Resources configmap.SDKResource `yaml:"resources"`
	// List of enabled SDK auto-instrumentations. Can be used to disable specific
	// language instrumentations.
	EnabledSDKs []servicesextra.InstrumentableType `yaml:"enabled_sdks"`
}

func (s *SDKInject) Validate() error {
	if s.ImageVersion == "" {
		return fmt.Errorf("image volume version is required")
	}

	if s.Endpoint == "" && s.Protocol != "" {
		return fmt.Errorf("please specify the exporter_otlp_endpoint when choosing your OTLP protocol %s", string(s.Protocol))
	}

	return nil
}

func (s *SDKInject) PackageVersion() string {
	h := sha256.Sum224([]byte(s.ImageVersion))
	return hex.EncodeToString(h[:]) // 56 chars, fits in 63-char label limit
}

// WebhookConfig contains the configuration for the mutating webhook
// Functionality under active development
// TODO: most of the following options are not having effect. They must be moved to k8s-injection-controller
type WebhookConfig struct {
	// ExternalWebhook delegates the functionality of the mutating webhook to an external controller/operator
	ExternalWebhook string `yaml:"external_deployment_name" env:"BEYLA_EXTERNAL_WEBHOOK_DEPLOYMENT_NAME"`
}

func (w WebhookConfig) Enabled() bool {
	return w.ExternalWebhook != ""
}

type ConfigError string

func (e ConfigError) Error() string {
	return string(e)
}

func (c *Config) Validate() error {
	return c.validate(validationContext{})
}

func (c *Config) ValidateForRefresh() error {
	return c.validate(validationContext{applicationPipelineInitialized: true})
}

type validationContext struct {
	applicationPipelineInitialized bool
}

// nolint:cyclop
func (c *Config) validate(context validationContext) error {
	if c.Discovery.SurveyRetention < 0 {
		return ConfigError("discovery.survey_retention must be non-negative")
	}
	if err := c.validateInstrumentAllLocal(); err != nil {
		return err
	}
	obiCfg := c.AsOBI()
	if err := c.validateServiceIdentity(); err != nil {
		return ConfigError(err.Error())
	}
	if err := obiCfg.Discovery.Validate(); err != nil {
		return ConfigError(err.Error())
	}
	for _, detector := range c.ResourceDetectors {
		if err := obimeta.ValidateResourceDetector(string(detector)); err != nil {
			return ConfigError(fmt.Sprintf("resource_detectors: %s: %s", detector, err.Error()))
		}
	}

	appEnabled := context.applicationPipelineInitialized || c.Enabled(FeatureAppO11y)

	if !c.Enabled(FeatureNetO11y) && !appEnabled &&
		!c.Enabled(FeatureStatsO11y) && !c.GPUMetricsEnabled() && !c.Injector.Webhook.Enabled() {
		return ConfigError("missing application discovery section or network metrics configuration. Check documentation.")
	}
	if c.EBPF.BatchLength == 0 {
		return ConfigError("BEYLA_BPF_BATCH_LENGTH must be at least 1")
	}
	if !c.EBPF.TCBackend.Valid() {
		return ConfigError("Invalid BEYLA_BPF_TC_BACKEND value")
	}

	if !context.applicationPipelineInitialized && c.willUseTC() {
		if err := tcmanager.EnsureCiliumCompatibility(c.EBPF.TCBackend); err != nil {
			return ConfigError(fmt.Sprintf("Cilium compatibility error: %s", err.Error()))
		}
	}

	if c.Attributes.Kubernetes.InformersSyncTimeout == 0 {
		return ConfigError("BEYLA_KUBE_INFORMERS_SYNC_TIMEOUT duration must be greater than 0s")
	}

	if err := c.Logs.Validate(); err != nil {
		return ConfigError(err.Error())
	}
	if c.ExceptionsEnabled() && !c.Logs.Enabled() {
		return ConfigError("exception capture requires otel_logs_export or a logs consumer")
	}

	if c.Enabled(FeatureNetO11y) && !c.Grafana.OTLP.MetricsEnabled() &&
		!c.OTELMetrics.EndpointEnabled() && !c.Prometheus.EndpointEnabled() &&
		!c.NetworkFlows.Print {
		return ConfigError("enabling network metrics requires to enable at least the OpenTelemetry" +
			" metrics exporter: grafana, otel_metrics_export or prometheus_export sections in the YAML configuration file; or the" +
			" OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_METRICS_ENDPOINT or BEYLA_PROMETHEUS_PORT environment variables. For debugging" +
			" purposes, you can also set BEYLA_NETWORK_PRINT_FLOWS=true")
	}

	if c.Enabled(FeatureStatsO11y) && !c.Grafana.OTLP.MetricsEnabled() &&
		!c.OTELMetrics.EndpointEnabled() && !c.Prometheus.EndpointEnabled() &&
		!c.Stats.Print {
		return ConfigError("enabling stat metrics requires to enable at least the OpenTelemetry" +
			" metrics exporter: grafana, otel_metrics_export or prometheus_export sections in the YAML configuration file; or the" +
			" OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_METRICS_ENDPOINT or BEYLA_PROMETHEUS_PORT environment variables. For debugging" +
			" purposes, you can also set BEYLA_STATS_PRINT_STATS=true")
	}

	if !c.TracePrinter.Valid() {
		return ConfigError(fmt.Sprintf("invalid value for trace_printer: '%s'", c.TracePrinter))
	}

	if appEnabled && !c.TracePrinter.Enabled() &&
		!c.Grafana.OTLP.MetricsEnabled() && !c.Grafana.OTLP.TracesEnabled() &&
		!c.OTELMetrics.EndpointEnabled() && !c.Traces.Enabled() && !c.Logs.Enabled() &&
		!c.Prometheus.EndpointEnabled() && !c.TracePrinter.Enabled() {
		return ConfigError("you need to define at least one exporter: trace_printer," +
			" grafana, otel_metrics_export, otel_traces_export, otel_logs_export or prometheus_export")
	}

	if appEnabled &&
		(c.Prometheus.EndpointEnabled() && c.OTELMetrics.EndpointEnabled()) {
		if err := c.resolveSpanMetricsFormats(); err != nil {
			return err
		}
		// Per-service sections can enable features the top-level list does not, and they
		// drive the exporters through JoinMetricsConfig, so report against the same set.
		c.warnDeprecatedMetricsFeatures()
	}

	if c.Routes != nil && len(c.Routes.WildcardChar) > 1 {
		return ConfigError("wildcard_char can only be a single character, multiple characters are not allowed")
	}

	if c.InternalMetrics.Exporter == imetrics.InternalMetricsExporterOTEL && c.InternalMetrics.Prometheus.Port != 0 {
		return ConfigError("you can't enable both OTEL and Prometheus internal metrics")
	}
	if c.InternalMetrics.Exporter == imetrics.InternalMetricsExporterOTEL && !c.OTELMetrics.EndpointEnabled() && !c.Grafana.OTLP.MetricsEnabled() {
		return ConfigError("you can't enable OTEL internal metrics without enabling OTEL metrics")
	}

	if c.Injector.Webhook.Enabled() {
		proto := c.Injector.Protocol
		hasEndpoint := c.Injector.Endpoint != ""
		if !hasEndpoint && c.Injector.ExportedSignals.TracesEnabled() && c.Traces.Enabled() {
			proto = c.Traces.GetProtocol()
			hasEndpoint = true
		}
		if !hasEndpoint && c.Injector.ExportedSignals.MetricsEnabled() && c.OTELMetrics.EndpointEnabled() {
			proto = c.OTELMetrics.GetProtocol()
			hasEndpoint = true
		}
		if !hasEndpoint {
			return ConfigError("working with OTEL SDK injection requires defining an OTLP endpoint")
		}
		pos := slices.IndexFunc([]otelcfg.Protocol{otelcfg.ProtocolHTTPJSON, otelcfg.ProtocolHTTPProtobuf, otelcfg.ProtocolGRPC, ""}, func(p otelcfg.Protocol) bool {
			return p == proto
		})
		if pos < 0 {
			return ConfigError(fmt.Sprintf("unsupported OTEL traces export protocol %s", proto))
		}

		if err := c.Injector.Validate(); err != nil {
			return err
		}
	}

	if err := c.PeerMetadata.Validate(); err != nil {
		return ConfigError(err.Error())
	}

	return nil
}

// spanMetricsFeatureMasks returns every feature list that feeds the span-metrics exporters:
// the top-level one plus each per-service one. JoinMetricsConfig ORs them together, so a
// format conflict left unresolved in any of them decides the naming for all services.
// The masks are taken from the Beyla configuration, so that resolving a conflict mutates
// the configuration that is later converted into the OBI one.
func (c *Config) spanMetricsFeatureMasks() []*export.Features {
	masks := make([]*export.Features, 0, 1+len(c.Discovery.Instrument)+len(c.Discovery.Services))
	masks = append(masks, &c.Metrics.Features)
	for i := range c.Discovery.Instrument {
		masks = append(masks, &c.Discovery.Instrument[i].Metrics.Features)
	}
	for i := range c.Discovery.Services {
		masks = append(masks, &c.Discovery.Services[i].Metrics.Features)
	}
	return masks
}

// resolveSpanMetricsFormats rejects an explicit legacy + OTel combination and resolves the
// implicit one coming from "all"/"*" in favor of OTel, for every feature list that reaches
// the exporters. Resolving only the top-level list would let a per-service "all" put every
// span-metrics service back on the legacy names.
func (c *Config) resolveSpanMetricsFormats() error {
	resolved := false
	for _, features := range c.spanMetricsFeatureMasks() {
		if features.InvalidSpanMetricsConfig() {
			return ConfigError("you can only enable one format of span metrics," +
				" application_span or application_span_otel")
		}
		if features.ResolveSpanMetricsConflict() {
			resolved = true
		}
	}
	if resolved {
		// AsOBI caches its result and copies the top-level metrics section by value, so the
		// cached conversion must be dropped for the exporters to see the resolved features.
		c.invalidateOBICache()
	}

	// The exporters choose the metric names from the OR of all masks, so a legacy format in
	// one list and OTel in another would silently select legacy names for every service.
	// Each mask is already conflict-free here, so a joined conflict is always cross-mask.
	if c.AsOBI().JoinMetricsConfig().Features.InvalidSpanMetricsConfig() {
		return ConfigError("you can only enable one format of span metrics across the" +
			" top-level and per-service metrics features, application_span or" +
			" application_span_otel")
	}

	// Reachable only through "all"/"*": an explicit combination is rejected above. The user
	// did not pick the legacy format, so report the resolution without a deprecation notice.
	if resolved {
		slog.Warn("application_span and application_span_otel cannot be used together," +
			" application_span_otel is selected automatically")
	}
	return nil
}

// warnDeprecatedMetricsFeatures reports every deprecated metrics feature that is still
// enabled, across the top-level and per-service configurations.
func (c *Config) warnDeprecatedMetricsFeatures() {
	for _, deprecated := range c.AsOBI().JoinMetricsConfig().Features.DeprecatedEnabled() {
		if deprecated.Replacement == "" {
			slog.Warn("metrics feature is deprecated and will be removed in a future release",
				"feature", deprecated.Name)
			continue
		}
		slog.Warn("metrics feature is deprecated and will be removed in a future release",
			"feature", deprecated.Name, "use", deprecated.Replacement)
	}
}

// validateInstrumentAllLocal rejects competing instrumentation selectors.
func (c *Config) validateInstrumentAllLocal() error {
	if c.Discovery.InstrumentAllLocal && (c.Port.Len() > 0 || c.TargetPIDs.Len() > 0 || c.AutoTargetExe.IsSet() ||
		c.AutoTargetLanguage.IsSet() || c.Exec.IsSet() ||
		len(c.Discovery.Instrument) > 0 || len(c.Discovery.Services) > 0) {
		return ConfigError("discovery.instrument_all_local is mutually exclusive with other instrumentation selectors")
	}
	return nil
}

func (c *Config) promNetO11yEnabled() bool {
	return c.Prometheus.EndpointEnabled() && c.Metrics.Features.AnyNetwork()
}

func (c *Config) otelNetO11yEnabled() bool {
	return (c.OTELMetrics.EndpointEnabled() || c.Grafana.OTLP.MetricsEnabled()) && c.Metrics.Features.AnyNetwork()
}

func (c *Config) promStatsO11yEnabled() bool {
	return c.Prometheus.EndpointEnabled() && c.Metrics.Features.StatMetrics()
}

func (c *Config) otelStatsO11yEnabled() bool {
	return (c.OTELMetrics.EndpointEnabled() || c.Grafana.OTLP.MetricsEnabled()) && c.Metrics.Features.StatMetrics()
}

// GPUMetricsEnabled reports whether GPU metrics and a metrics exporter are enabled.
func (c *Config) GPUMetricsEnabled() bool {
	obiCfg := c.AsOBI()
	return bexport.Has(obiCfg.JoinMetricsConfig().Features, bexport.FeatureGPU) &&
		(obiCfg.OTELMetrics.EndpointEnabled() || c.Prometheus.EndpointEnabled())
}

func (c *Config) willUseTC() bool {
	// nolint:staticcheck
	// remove after deleting ContextPropagationEnabled
	return c.EBPF.ContextPropagation == obicfg.ContextPropagationAll ||
		c.EBPF.ContextPropagation == obicfg.ContextPropagationTCP ||
		(c.Enabled(FeatureNetO11y) && c.NetworkFlows.Source == obi.EbpfSourceTC)
}

// Enabled checks if a given Beyla feature is enabled according to the global configuration
func (c *Config) appO11yEnabled() bool {
	return c.InstrumentationEnabled() || c.Discovery.SurveyEnabled()
}

func (c *Config) InstrumentationEnabled() bool {
	return c.Port.Len() > 0 || c.AutoTargetExe.IsSet() || c.AutoTargetLanguage.IsSet() || c.Exec.IsSet() ||
		c.Exec.IsSet() || c.Discovery.AppDiscoveryEnabled()
}

func (c *Config) Enabled(feature Feature) bool {
	switch feature {
	case FeatureNetO11y:
		return c.NetworkFlows.Enable || c.promNetO11yEnabled() || c.otelNetO11yEnabled()
	case FeatureAppO11y:
		return c.appO11yEnabled()
	case FeatureStatsO11y:
		return c.promStatsO11yEnabled() || c.otelStatsO11yEnabled()
	}
	return false
}

// ExternalLogger sets the logging capabilities of Beyla.
// Used for integrating Beyla with an external logging system (for example Alloy)
// TODO: maybe this method has too many responsibilities, as it affects the global logger.
func (c *Config) ExternalLogger(handler slog.Handler, debugMode bool) {
	slog.SetDefault(slog.New(handler))
	if debugMode {
		c.TracePrinter = debug.TracePrinterText
		c.EBPF.BpfDebug = true
		c.EBPF.ProtocolDebug = true
		if c.NetworkFlows.Enable {
			c.NetworkFlows.Print = true
		}
	}
}

// LoadConfig overrides configuration in the following order (from less to most priority)
// 1 - Default configuration (defaultConfig variable)
// 2 - Contents of the provided file reader (nillable)
// 3 - Environment variables
func LoadConfig(file io.Reader) (*Config, error) {
	OverrideOBIGlobalConfig()
	return loadConfigFile(file, nil)
}

func loadConfigFile(file io.Reader, environment map[string]string) (*Config, error) {
	var files []ConfigFile
	if file != nil {
		data, err := io.ReadAll(file)
		if err != nil {
			return nil, fmt.Errorf("reading YAML configuration: %w", err)
		}
		files = []ConfigFile{{Path: "configuration", Data: data}}
	}
	cfg, _, err := loadConfigFiles(files, environment)
	return cfg, err
}

// normalizeConfig normalizes user input to a common set of assumptions that are global to Beyla/OBI
// TODO: this replicates a private function in OBI repo. We should make it public and invoke it here instead.
func normalizeConfig(c *Config) {
	if c.Discovery.SurveyEnabled() || c.Discovery.InstrumentAllLocal {
		c.Discovery.OverrideDefaultExcludeForSurvey()
	}
	c.Attributes.Select.Normalize()
	defaultServiceNameMetricAttributes(c)
	// backwards compatibility assumptions for the deprecated Metric feature sections in OTEL and Prom metrics config.
	// Old, deprecated properties would take precedence over metrics > features, to avoid breaking changes.
	if c.OTELMetrics.EndpointEnabled() && c.OTELMetrics.DeprFeatures != 0 {
		// if the user has overridden otel_metrics_export > features
		c.Metrics.Features = c.OTELMetrics.DeprFeatures
	} else if c.Prometheus.EndpointEnabled() && c.Prometheus.DeprFeatures != 0 {
		// if the user has overridden prometheus_export > features
		c.Metrics.Features = c.Prometheus.DeprFeatures
	}
	// Deprecated: to be removed together with OTEL_EBPF_NETWORK_METRICS bool flag
	if c.NetworkFlows.Enable {
		c.Metrics.Features |= export.FeatureNetwork
	}

	c.OTELMetrics.ExtraSpanResourceLabels = appendDefaultResourceLabels(c.OTELMetrics.ExtraSpanResourceLabels)
	c.Prometheus.ExtraSpanResourceLabels = appendDefaultResourceLabels(c.Prometheus.ExtraSpanResourceLabels)

	// GenAI APIs are HTTP at the moment, so we only enable HTTP instrumentation for Sigil
	c.SigilExport.Instrumentations = []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP}
}

// defaultServiceNameMetricAttributes sets service.name and service.namespace as
// default metric-level attributes (also being reported as Resource attributes),
// which matches some Grafana Cloud metric queries.
//
// If the user has already configured the "app" extra_group_attributes group themselves,
// their configuration is respected and this default is not applied.
func defaultServiceNameMetricAttributes(c *Config) {
	if _, userConfigured := c.Attributes.ExtraGroupAttributes["app"]; userConfigured {
		return
	}
	if c.Attributes.ExtraGroupAttributes == nil {
		c.Attributes.ExtraGroupAttributes = map[string][]attr.Name{}
	}
	c.Attributes.ExtraGroupAttributes["app"] = []attr.Name{attr.ServiceName, attr.ServiceNamespace}
}

func appendDefaultResourceLabels(dst []string) []string {
	// appends mandatory resource labels to a slice and deduplicates it. Sorting keeps the
	// result stable, so reloading an unchanged configuration yields an equal one.
	labels := maps2.SetToSlice(maps2.SliceToSet(append(dst,
		string(attr.K8sClusterName),
		string(attr.K8sNamespaceName),
		string(attr.K8sNodeName),
		string(semconv.ServiceVersionKey),
		string(semconv.DeploymentEnvironmentNameKey),
		string(semconv.CloudAvailabilityZoneKey),
		string(semconv.CloudRegionKey))))
	slices.Sort(labels)
	return labels
}
