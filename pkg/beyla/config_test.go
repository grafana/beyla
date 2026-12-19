package beyla

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	obiconfig "go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/debug"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/transform"

	"github.com/grafana/beyla/v3/pkg/export/otel"
	"github.com/grafana/beyla/v3/pkg/export/otel/bexport"
	"github.com/grafana/beyla/v3/pkg/internal/infraolly/process"
	servicesextra "github.com/grafana/beyla/v3/pkg/services"
)

type envMap map[string]string

func TestDefaultConfigEnablesReverseDNS(t *testing.T) {
	assert.Equal(t,
		[]transform.Source{transform.SourceK8s, transform.SourceRDNS},
		DefaultConfig().NameResolver.Sources,
	)
}

func TestConfig_Overrides(t *testing.T) {
	userConfig := bytes.NewBufferString(`
trace_printer: json
shutdown_timeout: 30s
channel_buffer_len: 33
channel_send_timeout: 2m
channel_send_timeout_panic: true
ebpf:
  functions:
    - FooBar
otel_metrics_export:
  ttl: 5m
  endpoint: localhost:3030
  buckets:
    duration_histogram: [0, 1, 2]
  histogram_aggregation: base2_exponential_bucket_histogram
  extra_span_resource_attributes:
    - k8s.pod.uid
prometheus_export:
  ttl: 1s
  buckets:
    request_size_histogram: [0, 10, 20, 22]
    response_size_histogram: [0, 10, 20, 22]
    gen_ai_client_token_usage_histogram: [1, 2, 3, 4]
    gen_ai_client_operation_duration_histogram: [5, 6, 7, 8]
  extra_span_resource_attributes:
    - k8s.pod.uid
attributes:
  kubernetes:
    kubeconfig_path: /foo/bar
    enable: true
    informers_sync_timeout: 30s
    resource_labels:
      service.namespace: ["huha.com/yeah"]
  instance_id:
    dns: true
  host_id:
    override: the-host-id
    fetch_timeout: 4s
  select:
    beyla.network.flow:
      include: ["foo", "bar"]
      exclude: ["baz", "bae"]
  extra_group_attributes:
    k8s_app_meta: ["k8s.app.version"]
discovery:
  services:                                                                                                                                                                                                      
    - k8s_namespace: .  
  instrument:
    - k8s_pod_name: "*"
network:
  enable: true
  cidrs:
    - 10.244.0.0/16
`)
	t.Setenv("BEYLA_EXECUTABLE_NAME", "tras")
	t.Setenv("BEYLA_NETWORK_AGENT_IP", "1.2.3.4")
	t.Setenv("BEYLA_OPEN_PORT", "8080-8089")
	t.Setenv("OTEL_SERVICE_NAME", "svc-name")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "localhost:3131")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "localhost:3232")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf")
	t.Setenv("BEYLA_INTERNAL_METRICS_PROMETHEUS_PORT", "3210")
	t.Setenv("GRAFANA_CLOUD_SUBMIT", "metrics,traces")
	t.Setenv("KUBECONFIG", "/foo/bar")
	t.Setenv("BEYLA_NAME_RESOLVER_SOURCES", "k8s,dns")
	defer unsetOBIEnv(t)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	assert.NoError(t, cfg.Validate())

	// first test executable, as we can't test equality on it
	assert.True(t, cfg.Exec.MatchString("atrassss"))
	assert.False(t, cfg.Exec.MatchString("foobar"))

	// test also openports by the same reason
	assert.True(t, cfg.Port.Matches(8088))
	assert.False(t, cfg.Port.Matches(8078))
	assert.False(t, cfg.Port.Matches(8098))

	nc := obi.DefaultNetworkConfig
	nc.Enable = true
	nc.AgentIP = "1.2.3.4"
	var cidrNC obi.NetworkConfig
	require.NoError(t, yaml.Unmarshal([]byte("cidrs:\n  - 10.244.0.0/16\n"), &cidrNC))
	nc.CIDRs = cidrNC.CIDRs

	nsNamespaceAttr := services.NewRegexp(".")
	nsPodNameAttr := services.NewGlob("*")

	metaSources := maps.Clone(kube.DefaultResourceLabels)
	metaSources["service.namespace"] = []string{"huha.com/yeah"}
	// uncache internal field
	cfg.obi = nil
	// sort some deduplicated values so we can compare consistently
	slices.Sort(cfg.OTELMetrics.ExtraSpanResourceLabels)
	slices.Sort(cfg.Prometheus.ExtraSpanResourceLabels)

	assert.Equal(t, &Config{
		Exec:        cfg.Exec,
		Port:        cfg.Port,
		ServiceName: "svc-name",

		ChannelBufferLen:        33,
		ChannelSendTimeout:      2 * time.Minute,
		ChannelSendTimeoutPanic: true,

		LogLevel:        "INFO",
		LogFormat:       obi.LogFormatText,
		ShutdownTimeout: 30 * time.Second,
		EnforceSysCaps:  false,
		TracePrinter:    "json",
		EBPF: obiconfig.EBPFTracer{
			BatchLength:               100,
			BatchTimeout:              time.Second,
			WakeupLen:                 500,
			StatsWakeupDataBytes:      4096,
			HTTPRequestTimeout:        0,
			GoHTTPClientBufferTimeout: time.Second,
			MaxTransactionTime:        5 * time.Minute,
			TCBackend:                 obiconfig.TCBackendAuto,
			DNSRequestTimeout:         5 * time.Second,
			ContextPropagation:        obiconfig.ContextPropagationDisabled,
			RedisDBCache: obiconfig.RedisDBCacheConfig{
				Enabled: false,
				MaxSize: 1000,
			},
			BufferSizes: obiconfig.EBPFBufferSizes{
				MySQL:    0,
				Postgres: 0,
				Kafka:    0,
			},
			MySQLPreparedStatementsCacheSize:    1024,
			PostgresPreparedStatementsCacheSize: 1024,
			MSSQLPreparedStatementsCacheSize:    1024,
			MongoRequestsCacheSize:              1024,
			KafkaTopicUUIDCacheSize:             1024,
			KafkaConsumerGroupCacheSize:         4096,
			KafkaConsumerGroupTTL:               2 * time.Minute,
			CouchbaseDBCacheSize:                1024,
			PayloadExtraction: obiconfig.PayloadExtraction{
				HTTP: obiconfig.HTTPConfig{
					SQLPP: obiconfig.SQLPPConfig{
						EndpointPatterns: []string{
							"/query/service",
						},
						PreparedStatementsCacheSize: 1024,
					},
					Enrichment: obiconfig.EnrichmentConfig{
						Policy: obiconfig.HTTPParsingPolicy{
							DefaultAction: obiconfig.HTTPParsingDefaultAction{
								Headers: obiconfig.HTTPParsingActionExclude,
								Body:    obiconfig.HTTPParsingActionExclude,
							},
							DefaultObfuscationString: "***",
						},
						Rules: []obiconfig.HTTPParsingRule{},
					},
				},
			},
			LogEnricher: obiconfig.LogEnricherConfig{
				FieldNames: obiconfig.LogEnricherFieldNames{
					TraceID: "trace_id",
					SpanID:  "span_id",
				},
				PlainText: obiconfig.LogEnricherPlainTextConfig{
					Enabled:   true,
					Placement: obiconfig.LogEnricherPlacementSuffix,
					Multiline: obiconfig.LogEnricherMultilineFirstLine,
				},
				CacheTTL:              30 * time.Minute,
				CacheSize:             128,
				AsyncWriterWorkers:    8,
				AsyncWriterChannelLen: 500,
			},
			BPFFSPath:      "/sys/fs/bpf/",
			InstrumentCuda: obiconfig.CudaModeAuto,
		},
		Grafana: otel.GrafanaConfig{
			OTLP: otel.GrafanaOTLP{
				Submit: []string{"metrics", "traces"},
			},
		},
		NetworkFlows: nc,
		Stats:        obi.DefaultStatsConfig,
		Metrics: perapp.GlobalMetricsConfig{
			Features: export.FeatureApplicationRED | export.FeatureApplicationSizes | export.FeatureNetwork,
		},
		Logs: LogsConfig{BatchMaxSize: 512, QueueSize: 2048, BatchTimeout: time.Second},
		OTELMetrics: otelcfg.MetricsConfig{
			OTELIntervalMS:    60_000,
			CommonEndpoint:    "localhost:3131",
			MetricsEndpoint:   "localhost:3030",
			MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
			ReportersCacheLen: ReporterLRUSize,
			Buckets: export.Buckets{
				DurationHistogram:            []float64{0, 1, 2},
				RequestSizeHistogram:         export.DefaultBuckets.RequestSizeHistogram,
				ResponseSizeHistogram:        export.DefaultBuckets.ResponseSizeHistogram,
				GenAITokenUsageHistogram:     export.DefaultBuckets.GenAITokenUsageHistogram,
				GenAIClientDurationHistogram: export.DefaultBuckets.GenAIClientDurationHistogram,
				StatTCPRttHistogram:          export.DefaultBuckets.StatTCPRttHistogram,
				V8JSGCDurationHistogram:      export.DefaultBuckets.V8JSGCDurationHistogram,
				JVMGCDurationHistogram:       export.DefaultBuckets.JVMGCDurationHistogram,
			},
			Instrumentations: []instrumentations.Instrumentation{
				instrumentations.InstrumentationALL,
			},
			HistogramAggregation: "base2_exponential_bucket_histogram",
			ExponentialHistogram: otelcfg.ExponentialHistogramConfig{
				MaxSize:  160,
				MaxScale: 20,
			},
			TTL:               5 * time.Minute,
			ConnectionInfoTTL: 15 * time.Minute,
			ExtraSpanResourceLabels: []string{
				"cloud.availability_zone",
				"cloud.region",
				"deployment.environment.name",
				"k8s.cluster.name",
				"k8s.namespace.name",
				"k8s.node.name",
				"k8s.pod.uid", // non-default: injected in test config
				"service.version",
			},
		},
		Traces: otelcfg.TracesConfig{
			TracesProtocol:    otelcfg.ProtocolHTTPProtobuf,
			CommonEndpoint:    "localhost:3131",
			TracesEndpoint:    "localhost:3232",
			BatchMaxSize:      4096,
			QueueSize:         16384,
			BatchTimeout:      15 * time.Second,
			ReportersCacheLen: ReporterLRUSize,
			Instrumentations: []instrumentations.Instrumentation{
				instrumentations.InstrumentationHTTP,
				instrumentations.InstrumentationGRPC,
				instrumentations.InstrumentationSQL,
				instrumentations.InstrumentationRedis,
				instrumentations.InstrumentationKafka,
				instrumentations.InstrumentationMQTT,
				instrumentations.InstrumentationNATS,
				instrumentations.InstrumentationAMQP,
				instrumentations.InstrumentationMongo,
				instrumentations.InstrumentationCouchbase,
				instrumentations.InstrumentationMemcached,
				instrumentations.InstrumentationSunRPC,
				instrumentations.InstrumentationAerospike,
				// no traces for DNS and GPU by default
			},
		},
		Prometheus: prom.PrometheusConfig{
			Path: "/metrics",
			Instrumentations: []instrumentations.Instrumentation{
				instrumentations.InstrumentationALL,
			},
			NativeHistogram:             prom.DefaultNativeHistogramConfig,
			TTL:                         time.Second,
			ConnectionInfoTTL:           15 * time.Minute,
			SpanMetricsServiceCacheSize: 10000,
			Buckets: export.Buckets{
				DurationHistogram:            export.DefaultBuckets.DurationHistogram,
				RequestSizeHistogram:         []float64{0, 10, 20, 22},
				ResponseSizeHistogram:        []float64{0, 10, 20, 22},
				GenAITokenUsageHistogram:     []float64{1, 2, 3, 4},
				GenAIClientDurationHistogram: []float64{5, 6, 7, 8},
				StatTCPRttHistogram:          export.DefaultBuckets.StatTCPRttHistogram,
				V8JSGCDurationHistogram:      export.DefaultBuckets.V8JSGCDurationHistogram,
				JVMGCDurationHistogram:       export.DefaultBuckets.JVMGCDurationHistogram,
			},
			ExtraSpanResourceLabels: []string{
				"cloud.availability_zone",
				"cloud.region",
				"deployment.environment.name",
				"k8s.cluster.name",
				"k8s.namespace.name",
				"k8s.node.name",
				"k8s.pod.uid", // non-default: injected in test config
				"service.version",
			},
		},
		InternalMetrics: imetrics.InternalMetricsConfig{
			Exporter: imetrics.InternalMetricsExporterDisabled,
			AvoidedServices: imetrics.AvoidedServicesConfig{
				Limit: 2000, // avoidedsvc.DefaultLimit (OBI internal pkg, not importable)
			},
			Prometheus: imetrics.PrometheusEndpointConfig{
				Port: 3210,
				Path: "/internal/metrics",
			},
			BpfMetricScrapeInterval: 15 * time.Second,
		},
		Attributes: Attributes{
			InstanceID: obiconfig.InstanceIDConfig{
				HostnameDNSResolution: true,
			},
			Kubernetes: transform.KubernetesDecorator{
				KubeconfigPath:           "/foo/bar",
				Enable:                   kubeflags.EnabledTrue,
				InformersSyncTimeout:     30 * time.Second,
				ReconnectInitialInterval: 5 * time.Second,
				InformersResyncPeriod:    30 * time.Minute,
				ResourceLabels:           metaSources,
			},
			HostID: HostIDConfig{
				Override: "the-host-id",
			},
			Select: attributes.Selection{
				attributes.NetworkFlow.Section: attributes.InclusionLists{
					Include: []string{"foo", "bar"},
					Exclude: []string{"baz", "bae"},
				},
			},
			ExtraGroupAttributes: map[string][]attr.Name{
				"k8s_app_meta": {"k8s.app.version"},
				"app":          {attr.ServiceName, attr.ServiceNamespace},
			},
			RenameUnresolvedHosts:          "unresolved",
			RenameUnresolvedHostsOutgoing:  "outgoing",
			RenameUnresolvedHostsIncoming:  "incoming",
			MetadataRetry:                  metadata.DefaultRetryConfig,
			MetricSpanNameAggregationLimit: 100,
		},
		Routes: &transform.RoutesConfig{
			Unmatch:                   transform.UnmatchLowCardinality,
			WildcardChar:              "*",
			MaxPathSegmentCardinality: 10,
		},
		NameResolver: &NameResolverConfig{
			Sources:  []transform.Source{"k8s", "dns"},
			CacheLen: 1024,
			CacheTTL: 5 * time.Minute,
		},
		PeerMetadata:  DefaultConfig().PeerMetadata,
		CloudMetadata: obi.DefaultConfig.CloudMetadata,
		GPUDevices:    obi.DefaultConfig.GPUDevices,
		Processes: process.CollectConfig{
			RunMode:  process.RunModePrivileged,
			Interval: 5 * time.Second,
		},
		Discovery: servicesextra.BeylaDiscoveryConfig{
			ExcludeOTelInstrumentedServices: true,
			InferGoServiceNamespace:         true,
			InferJavaServiceNamespace:       true,
			MinProcessAge:                   5 * time.Second,
			ProcessContextPollInterval:      time.Second,
			Services: services.RegexDefinitionCriteria{{Metadata: map[string]*services.RegexpAttr{
				"k8s_namespace": &nsNamespaceAttr,
			}}},
			Instrument: services.GlobDefinitionCriteria{{Metadata: map[string]*services.GlobAttr{
				"k8s_pod_name": &nsPodNameAttr,
			}}},
			DefaultExcludeServices: services.RegexDefinitionCriteria{
				services.RegexSelector{
					Path: services.NewRegexp("(?:^|/)(beyla$|alloy$|prometheus-config-reloader$|otelcol[^/]*$)"),
				},
				services.RegexSelector{
					Metadata: map[string]*services.RegexpAttr{"k8s_namespace": &servicesextra.K8sDefaultNamespacesRegex},
				},
			},
			DefaultExcludeInstrument: services.GlobDefinitionCriteria{
				services.GlobAttributes{
					Path: services.NewGlob("{*beyla,*alloy,*prometheus-config-reloader,*ebpf-instrument,*obi,*otelcol,*otelcol-contrib,*otelcol-contrib[!/]*}"),
				},
				services.GlobAttributes{
					Metadata: map[string]*services.GlobAttr{"k8s_namespace": &servicesextra.K8sDefaultNamespacesGlob},
				},
				services.GlobAttributes{
					Metadata: map[string]*services.GlobAttr{"k8s_container_name": &servicesextra.K8sDefaultExcludeContainerNamesGlob},
				},
			},
			DefaultOtlpGRPCPort:   4317,
			RouteHarvesterTimeout: 10 * time.Second,
			RouteHarvestConfig: servicesextra.RouteHarvestingConfig{
				JavaHarvestDelay: 5 * time.Second,
			},
			ExcludedLinuxSystemPaths: []string{"/lib/systemd/", "/usr/lib/systemd/", "/usr/libexec/", "/sbin/", "/usr/sbin/"},
		},
		NodeJS:            obi.NodeJSConfig{Enabled: true},
		Java:              obi.JavaConfig{Enabled: true, Timeout: 45 * time.Second},
		Rust:              RustConfig{Enabled: true},
		JVMRuntimeMetrics: obi.JVMRuntimeMetricsConfig{SamplingInterval: time.Second},
		Injector: SDKInject{
			EnabledSDKs: []servicesextra.InstrumentableType{
				{InstrumentableType: svc.InstrumentableJava},
				{InstrumentableType: svc.InstrumentableDotnet},
				{InstrumentableType: svc.InstrumentableNodejs},
				{InstrumentableType: svc.InstrumentablePython},
				{InstrumentableType: svc.InstrumentableRuby},
			},
		},
		DotnetRuntimeMetrics: obi.DefaultConfig.DotnetRuntimeMetrics,
		SigilExport: otelcfg.TracesConfig{
			Instrumentations: []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		},
		HealthCheck: obi.HealthCheckConfig{
			ListenAddress: "127.0.0.1",
		},
	}, cfg)
}

func TestConfig_ServiceName(t *testing.T) {
	// ServiceName property can be handled via two different env vars BEYLA_SERVICE_NAME and OTEL_SERVICE_NAME (for
	// compatibility with OpenTelemetry)
	t.Setenv("BEYLA_SERVICE_NAME", "some-svc-name")
	cfg, err := LoadConfig(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.Equal(t, "some-svc-name", cfg.ServiceName)
}

func TestConfig_DefaultServiceNameMetricAttributes(t *testing.T) {
	cfg, err := LoadConfig(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.Equal(t, []attr.Name{attr.ServiceName, attr.ServiceNamespace}, cfg.Attributes.ExtraGroupAttributes["app"])
}

func TestConfig_DefaultServiceNameMetricAttributes_UserOverride(t *testing.T) {
	cfg, err := LoadConfig(bytes.NewBufferString(`
attributes:
  extra_group_attributes:
    app: ["k8s.pod.uid"]
`))
	require.NoError(t, err)
	assert.Equal(t, []attr.Name{"k8s.pod.uid"}, cfg.Attributes.ExtraGroupAttributes["app"])
}

func TestConnectionInfoFeatureConfig(t *testing.T) {
	t.Run("YAML top-level features reach OBI", func(t *testing.T) {
		cfg, err := LoadConfig(bytes.NewBufferString(`
metrics:
  features: [application_service_graph_connection_info]
`))
		require.NoError(t, err)
		assert.Equal(t, export.FeatureConnectionInfo, cfg.Metrics.Features)
		assert.True(t, cfg.AsOBI().JoinMetricsConfig().Features.ConnectionInfo())
	})

	t.Run("environment features reach OBI", func(t *testing.T) {
		cfg := loadConfig(t, envMap{
			"BEYLA_METRICS_FEATURES": "application_service_graph_connection_info",
		})
		assert.Equal(t, export.FeatureConnectionInfo, cfg.Metrics.Features)
		assert.True(t, cfg.AsOBI().JoinMetricsConfig().Features.ConnectionInfo())
	})

	t.Run("per-service features reach OBI", func(t *testing.T) {
		cfg, err := LoadConfig(bytes.NewBufferString(`
metrics:
  features: [application]
discovery:
  instrument:
    - exe_path: server
      metrics:
        features: [application_service_graph_connection_info]
`))
		require.NoError(t, err)
		require.Len(t, cfg.Discovery.Instrument, 1)
		assert.Equal(t, export.FeatureConnectionInfo, cfg.Discovery.Instrument[0].Metrics.Features)
		assert.Equal(t, export.FeatureApplicationRED|export.FeatureApplicationSizes, cfg.Metrics.Features)
		assert.Equal(t, export.FeatureConnectionInfo, cfg.AsOBI().Discovery.Instrument[0].Metrics.Features)
		assert.True(t, cfg.AsOBI().JoinMetricsConfig().Features.ConnectionInfo())
	})

	t.Run("defaults and all remain opt-in", func(t *testing.T) {
		defaults := DefaultConfig().AsOBI().JoinMetricsConfig().Features
		assert.False(t, defaults.ConnectionInfo())

		cfg, err := LoadConfig(bytes.NewBufferString(`metrics:
  features: [all]
`))
		require.NoError(t, err)
		assert.False(t, cfg.AsOBI().JoinMetricsConfig().Features.ConnectionInfo())
	})
}

func TestConfig_ShutdownTimeout(t *testing.T) {
	t.Setenv("BEYLA_SHUTDOWN_TIMEOUT", "1m")
	cfg, err := LoadConfig(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.Equal(t, time.Minute, cfg.ShutdownTimeout)
}

func TestConfigValidate(t *testing.T) {
	testCases := []envMap{
		{"OTEL_EXPORTER_OTLP_ENDPOINT": "localhost:1234", "BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar"},
		{"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "localhost:1234", "BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar"},
		{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "localhost:1234", "BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar"},
		{"BEYLA_TRACE_PRINTER": "text", "BEYLA_SHUTDOWN_TIMEOUT": "1m", "BEYLA_EXECUTABLE_NAME": "foo"},
		{"BEYLA_TRACE_PRINTER": "json", "BEYLA_EXECUTABLE_NAME": "foo"},
		{"BEYLA_TRACE_PRINTER": "json_indent", "BEYLA_EXECUTABLE_NAME": "foo"},
		{"BEYLA_TRACE_PRINTER": "counter", "BEYLA_EXECUTABLE_NAME": "foo"},
		{"BEYLA_PROMETHEUS_PORT": "8080", "BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar"},
		{"BEYLA_INTERNAL_OTEL_METRICS": "true", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "localhost:1234", "BEYLA_EXECUTABLE_NAME": "foo"},
	}
	for n, tc := range testCases {
		t.Run(fmt.Sprint("case", n), func(t *testing.T) {
			assert.NoError(t, loadConfig(t, tc).Validate())
		})
	}
}

func TestConfigValidate_error(t *testing.T) {
	testCases := []envMap{
		{"OTEL_EXPORTER_OTLP_ENDPOINT": "localhost:1234", "INSTRUMENT_FUNC_NAME": "bar"},
		{"BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar", "BEYLA_TRACE_PRINTER": "disabled"},
		{"BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar", "BEYLA_TRACE_PRINTER": ""},
		{"BEYLA_EXECUTABLE_NAME": "foo", "INSTRUMENT_FUNC_NAME": "bar", "BEYLA_TRACE_PRINTER": "invalid"},
	}
	for n, tc := range testCases {
		t.Run(fmt.Sprint("case", n), func(t *testing.T) {
			assert.Error(t, loadConfig(t, tc).Validate())
		})
	}
}

// Ported from OBI's TestConfigValidate_DeprecatedMetricsFeatureWarning. Beyla only resolves
// the span-metrics format when both metrics exporters are enabled, so every case below
// configures them.
func TestConfigValidate_SpanMetricsFeatures(t *testing.T) {
	const exporters = `
otel_metrics_export:
  endpoint: http://otelcol:4318
prometheus_export:
  port: 9090
`
	captureWarnings := func(t *testing.T, validate func(t *testing.T)) string {
		t.Helper()
		var logs bytes.Buffer
		restore := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(restore) })

		validate(t)
		return logs.String()
	}

	// validates the configuration, requiring it to be accepted, and returns it together with
	// the warnings logged during validation
	validConfig := func(t *testing.T, userConfig string) (*Config, string) {
		t.Helper()
		var cfg *Config
		logs := captureWarnings(t, func(t *testing.T) {
			loaded, err := LoadConfig(bytes.NewBufferString(exporters + userConfig))
			require.NoError(t, err)
			require.NoError(t, loaded.Validate())
			cfg = loaded
		})
		return cfg, logs
	}

	validationError := func(t *testing.T, userConfig string) error {
		t.Helper()
		cfg, err := LoadConfig(bytes.NewBufferString(exporters + userConfig))
		require.NoError(t, err)
		return cfg.Validate()
	}

	withFeatures := func(features string) string {
		return `
metrics:
  features: ` + features + `
discovery:
  instrument:
    - exe_path: foo
`
	}

	t.Run("warns for application_span", func(t *testing.T) {
		_, logs := validConfig(t, withFeatures(`["application", "application_span"]`))
		assert.Contains(t, logs, "feature=application_span")
		assert.Contains(t, logs, "use=application_span_otel")
	})

	// application_span_sizes has no OTel-named equivalent, so it is reported without a
	// replacement rather than pointing at a feature that does not exist.
	t.Run("warns for application_span_sizes without a replacement", func(t *testing.T) {
		_, logs := validConfig(t, withFeatures(`["application", "application_span_sizes"]`))
		assert.Contains(t, logs, "feature=application_span_sizes")
		assert.NotContains(t, logs, "use=")
	})

	t.Run("silent for application_span_otel", func(t *testing.T) {
		_, logs := validConfig(t, withFeatures(`["application", "application_span_otel"]`))
		assert.NotContains(t, logs, "deprecated")
	})

	// "all" enables both span-metric formats; the conflict is resolved in favor of OTel,
	// so application_span must not be reported as deprecated anywhere in the output --
	// including inside the conflict-resolution message, which only "all"/"*" ever sees.
	// application_span_sizes is not resolved away and keeps emitting, so it is reported.
	t.Run("all reports only the features that remain enabled", func(t *testing.T) {
		cfg, logs := validConfig(t, withFeatures(`["all"]`))
		assert.False(t, bexport.Any(cfg.Metrics.Features, export.FeatureSpanLegacy),
			"all must not select the legacy span metric names")
		assert.False(t, cfg.AsOBI().JoinMetricsConfig().Features.LegacySpanMetrics(),
			"the resolved features must reach the OBI configuration driving the exporters")
		assert.NotContains(t, logs, "feature=application_span ")
		assert.Contains(t, logs, "application_span_otel is selected automatically")
		assert.Contains(t, logs, "feature=application_span_sizes")
	})

	// A per-service "all" is joined into the mask that selects the exported metric names,
	// so it must be resolved to OTel just like the top-level list. Otherwise one service
	// saying "all" silently puts every span-metrics service back on the legacy names.
	t.Run("per-service all resolves to otel", func(t *testing.T) {
		cfg, logs := validConfig(t, `
metrics:
  features: ["application", "application_span_otel"]
discovery:
  instrument:
    - exe_path: foo
      metrics:
        features: ["all"]
`)
		assert.False(t, cfg.AsOBI().JoinMetricsConfig().Features.LegacySpanMetrics(),
			"per-service all must not select the legacy span metric names")
		assert.NotContains(t, logs, "feature=application_span ")
		assert.Contains(t, logs, "application_span_otel is selected automatically")
	})

	t.Run("explicit legacy and otel top-level is rejected", func(t *testing.T) {
		require.ErrorContains(t,
			validationError(t, withFeatures(`["application", "application_span", "application_span_otel"]`)),
			"you can only enable one format of span metrics")
	})

	t.Run("explicit legacy and otel per-service is rejected", func(t *testing.T) {
		require.ErrorContains(t, validationError(t, `
metrics:
  features: ["application"]
discovery:
  instrument:
    - exe_path: foo
      metrics:
        features: ["application_span", "application_span_otel"]
`), "you can only enable one format of span metrics")
	})

	// Each mask can be conflict-free while their OR is not: the exporters pick the metric
	// names from the joined mask, so a top-level legacy format with a per-service OTel one
	// would silently select legacy names for the very service that requested OTel.
	t.Run("legacy top-level with otel per-service is rejected", func(t *testing.T) {
		require.ErrorContains(t, validationError(t, `
metrics:
  features: ["application", "application_span"]
discovery:
  instrument:
    - exe_path: foo
      metrics:
        features: ["application_span_otel"]
`), "across the top-level and per-service metrics features")
	})

	t.Run("otel top-level with legacy per-service is rejected", func(t *testing.T) {
		require.ErrorContains(t, validationError(t, `
metrics:
  features: ["application", "application_span_otel"]
discovery:
  instrument:
    - exe_path: foo
      metrics:
        features: ["application_span"]
`), "across the top-level and per-service metrics features")
	})

	// Per-service sections feed the exporters through JoinMetricsConfig, so a feature
	// enabled only there must still be reported.
	t.Run("warns for a feature enabled only per-service", func(t *testing.T) {
		_, logs := validConfig(t, `
metrics:
  features: ["application"]
discovery:
  instrument:
    - exe_path: foo
      metrics:
        features: ["application_span"]
`)
		assert.Contains(t, logs, "feature=application_span")
		assert.Contains(t, logs, "use=application_span_otel")
	})
}

func TestConfigValidateDiscovery(t *testing.T) {
	userConfig := bytes.NewBufferString(`trace_printer: text
discovery:
  services:
    - name: foo
      k8s_pod_name: tralara
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
}

func TestConfigValidateDiscovery_Errors(t *testing.T) {
	for _, tc := range []string{
		`trace_printer: text
discovery:
  services:
    - name: missing-attributes
`, `trace_printer: text
discovery:
  services:
    - name: invalid-attribute
      k8s_unexisting_stuff: lalala
`,
	} {
		testCaseName := regexp.MustCompile("name: (.+)\n").FindStringSubmatch(tc)[1]
		t.Run(testCaseName, func(t *testing.T) {
			userConfig := bytes.NewBufferString(tc)
			cfg, err := LoadConfig(userConfig)
			require.NoError(t, err)
			require.Error(t, cfg.Validate())
		})
	}
}

func TestConfigValidate_Network_Kube(t *testing.T) {
	userConfig := bytes.NewBufferString(`
otel_metrics_export:
  endpoint: http://otelcol:4318
attributes:
  kubernetes:
    enable: true
  select:
    beyla_network_flow_bytes:
      include:
        - k8s.src.name
        - k8s.dst.name
network:
  enable: true
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
}

func TestConfigValidate_TracePrinter(t *testing.T) {
	type test struct {
		env      envMap
		errorMsg string
	}

	testCases := []test{
		{
			env:      envMap{"BEYLA_EXECUTABLE_NAME": "foo", "BEYLA_TRACE_PRINTER": "invalid_printer"},
			errorMsg: "invalid value for trace_printer: 'invalid_printer'",
		},
		{
			env:      envMap{"BEYLA_EXECUTABLE_NAME": "foo"},
			errorMsg: "you need to define at least one exporter: trace_printer, grafana, otel_metrics_export, otel_traces_export, otel_logs_export or prometheus_export",
		},
	}

	for i := range testCases {
		t.Run(fmt.Sprint("case", i), func(t *testing.T) {
			cfg := loadConfig(t, testCases[i].env)

			err := cfg.Validate()
			require.Error(t, err)
			assert.Equal(t, err.Error(), testCases[i].errorMsg)
		})
	}
}

func TestConfigValidate_TracePrinterFallback(t *testing.T) {
	env := envMap{"BEYLA_EXECUTABLE_NAME": "foo", "BEYLA_TRACE_PRINTER": "text"}

	cfg := loadConfig(t, env)

	err := cfg.Validate()
	require.NoError(t, err)
	assert.Equal(t, cfg.TracePrinter, debug.TracePrinterText)
}

func TestConfigValidateRoutes(t *testing.T) {
	userConfig := bytes.NewBufferString(`executable_name: foo
trace_printer: text
routes:
  unmatched: heuristic
  wildcard_char: "*"
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
}

func TestConfigValidateRoutes_Errors(t *testing.T) {
	for _, tc := range []string{
		`executable_name: foo
trace_printer: text
routes:
  unmatched: heuristic
  wildcard_char: "##"
`, `executable_name: foo
trace_printer: text
routes:
  unmatched: heuristic
  wildcard_char: "random"
`,
	} {
		testCaseName := regexp.MustCompile("wildcard_char: (.+)\n").FindStringSubmatch(tc)[1]
		t.Run(testCaseName, func(t *testing.T) {
			userConfig := bytes.NewBufferString(tc)
			cfg, err := LoadConfig(userConfig)
			require.NoError(t, err)
			require.Error(t, cfg.Validate())
		})
	}
}

func TestConfig_OtelGoAutoEnv(t *testing.T) {
	// OTEL_GO_AUTO_TARGET_EXE is an alias to OTEL_EBPF_AUTO_TARGET_EXE
	// (Compatibility with OpenTelemetry)
	t.Setenv("OTEL_GO_AUTO_TARGET_EXE", "*testserver")
	cfg, err := LoadConfig(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.True(t, cfg.AutoTargetExe.MatchString("/bin/testserver"))
	assert.False(t, cfg.AutoTargetExe.MatchString("somethingelse"))
}

func TestConfig_NetworkImplicit(t *testing.T) {
	// OTEL_GO_AUTO_TARGET_EXE is an alias to BEYLA_EXECUTABLE_NAME
	// (Compatibility with OpenTelemetry)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4318")
	t.Setenv("BEYLA_OTEL_METRIC_FEATURES", "network")
	cfg, err := LoadConfig(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.True(t, cfg.Enabled(FeatureNetO11y)) // Net o11y should be on
}

func TestConfig_NetworkImplicitProm(t *testing.T) {
	// OTEL_GO_AUTO_TARGET_EXE is an alias to BEYLA_EXECUTABLE_NAME
	// (Compatibility with OpenTelemetry)
	t.Setenv("BEYLA_PROMETHEUS_PORT", "9090")
	t.Setenv("BEYLA_PROMETHEUS_FEATURES", "network")
	cfg, err := LoadConfig(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.True(t, cfg.Enabled(FeatureNetO11y)) // Net o11y should be on
}

func TestConfig_ExternalLogger(t *testing.T) {
	type testCase struct {
		name          string
		handler       func(out io.Writer) slog.Handler
		expectedText  *regexp.Regexp
		expectedCfg   Config
		debugMode     bool
		networkEnable bool
	}
	for _, tc := range []testCase{{
		name: "default info log",
		handler: func(out io.Writer) slog.Handler {
			return slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})
		},
		expectedText: regexp.MustCompile(
			`^time=\S+ level=INFO msg=information arg=info$`),
	}, {
		name: "default debug log",
		handler: func(out io.Writer) slog.Handler {
			return slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})
		},
		expectedText: regexp.MustCompile(
			`^time=\S+ level=INFO msg=information arg=info
time=\S+ level=DEBUG msg=debug arg=debug$`),
		debugMode: true,
		expectedCfg: Config{
			TracePrinter: debug.TracePrinterText,
			EBPF:         obiconfig.EBPFTracer{BpfDebug: true, ProtocolDebug: true},
		},
	}, {
		name: "debug log with network flows",
		handler: func(out io.Writer) slog.Handler {
			return slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})
		},
		networkEnable: true,
		expectedText: regexp.MustCompile(
			`^time=\S+ level=INFO msg=information arg=info
time=\S+ level=DEBUG msg=debug arg=debug$`),
		debugMode: true,
		expectedCfg: Config{
			TracePrinter: debug.TracePrinterText,
			EBPF:         obiconfig.EBPFTracer{BpfDebug: true, ProtocolDebug: true},
			NetworkFlows: obi.NetworkConfig{Enable: true, Print: true},
		},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{NetworkFlows: obi.NetworkConfig{Enable: tc.networkEnable}}
			out := &bytes.Buffer{}
			cfg.ExternalLogger(tc.handler(out), tc.debugMode)
			slog.Info("information", "arg", "info")
			slog.Debug("debug", "arg", "debug")
			assert.Regexp(t, tc.expectedText, strings.TrimSpace(out.String()))
			assert.Equal(t, tc.expectedCfg, cfg)
		})
	}
}

func TestDefaultExclusionFilter(t *testing.T) {
	c := DefaultConfig().Discovery.DefaultExcludeServices

	assert.True(t, c[0].Path.MatchString("beyla"))
	assert.True(t, c[0].Path.MatchString("alloy"))
	assert.True(t, c[0].Path.MatchString("prometheus-config-reloader"))
	assert.True(t, c[0].Path.MatchString("otelcol-contrib"))

	assert.False(t, c[0].Path.MatchString("/usr/bin/beyla/test"))
	assert.False(t, c[0].Path.MatchString("/usr/bin/alloy/test"))
	assert.False(t, c[0].Path.MatchString("/usr/bin/otelcol-contrib/test"))

	assert.True(t, c[0].Path.MatchString("/beyla"))
	assert.True(t, c[0].Path.MatchString("/alloy"))
	assert.True(t, c[0].Path.MatchString("/bin/prometheus-config-reloader"))
	assert.True(t, c[0].Path.MatchString("/otelcol-contrib"))

	assert.True(t, c[0].Path.MatchString("/usr/bin/beyla"))
	assert.True(t, c[0].Path.MatchString("/usr/bin/alloy"))
	assert.True(t, c[0].Path.MatchString("/usr/bin/otelcol-contrib"))
	assert.True(t, c[0].Path.MatchString("/usr/bin/otelcol-contrib123"))
}

func TestWillUseTC(t *testing.T) {
	env := envMap{"BEYLA_BPF_CONTEXT_PROPAGATION": "disabled"}
	cfg := loadConfig(t, env)
	assert.False(t, cfg.willUseTC())

	env = envMap{"BEYLA_BPF_CONTEXT_PROPAGATION": "all"}
	cfg = loadConfig(t, env)
	assert.True(t, cfg.willUseTC())

	env = envMap{"BEYLA_BPF_CONTEXT_PROPAGATION": "headers"}
	cfg = loadConfig(t, env)
	assert.False(t, cfg.willUseTC())

	env = envMap{"BEYLA_BPF_CONTEXT_PROPAGATION": "disabled", "BEYLA_NETWORK_SOURCE": "tc", "BEYLA_NETWORK_METRICS": "true"}
	cfg = loadConfig(t, env)
	assert.True(t, cfg.willUseTC())
}

func TestOBIConfigConversion(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Prometheus.Port = 6060
	cfg.OTELMetrics.MetricsEndpoint = "http://localhost:4318"
	cfg.NetworkFlows.Enable = true
	cfg.Attributes.Kubernetes.Enable = kubeflags.EnabledTrue
	cfg.Attributes.HostID.Override = "test-instance-id"
	cfg.ServiceName = "test-service"
	cfg.Discovery = servicesextra.BeylaDiscoveryConfig{
		Instrument: services.GlobDefinitionCriteria{
			{Path: services.NewGlob("hello*")},
			{Path: services.NewGlob("bye*")},
		},
	}

	dst := cfg.AsOBI()
	assert.Equal(t, dst.Prometheus.Port, 6060)
	assert.Equal(t, dst.OTELMetrics.MetricsEndpoint, "http://localhost:4318")
	assert.True(t, dst.NetworkFlows.Enable)
	assert.Equal(t, kubeflags.EnabledTrue, dst.Attributes.Kubernetes.Enable)
	assert.Equal(t, "test-instance-id", dst.Attributes.HostID.Override)
	assert.Equal(t, "test-service", dst.ServiceName)
	assert.Equal(t,
		services.GlobDefinitionCriteria{
			{Path: services.NewGlob("hello*")},
			{Path: services.NewGlob("bye*")},
		},
		dst.Discovery.Instrument)
}

func TestConfigSurveyOverridesExcludeDefaults(t *testing.T) {
	userConfig := bytes.NewBufferString(`executable_name: foo
trace_printer: text
routes:
  unmatched: heuristic
  wildcard_char: "*"
discovery:
  services:
    - exe_path: python
      containers_only: true
  survey:
    - exe_path: .
      containers_only: true
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	assert.Equal(t, servicesextra.DefaultExcludeServicesWithSurvey, cfg.Discovery.DefaultExcludeServices)
	assert.Equal(t, servicesextra.DefaultExcludeInstrumentWithSurvey, cfg.Discovery.DefaultExcludeInstrument)
}

func TestConfigRunsWithJustInjector(t *testing.T) {
	userConfig := bytes.NewBufferString(`
injector:
  webhook:
    external_deployment_name: foo/bar
    port: 8443
    cert_path: /etc/webhook/certs/tls.crt
    key_path: /etc/webhook/certs/tls.key
  image_version: v1.0.0
otel_traces_export:
  endpoint: http://localhost:4317/v1/traces
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
}

func TestConfigRunsWithJustInjectorButNotWithoutImageVolume(t *testing.T) {
	userConfig := bytes.NewBufferString(`
injector:
  webhook:
    external_deployment_name: foo/bar
    port: 8443
    cert_path: /etc/webhook/certs/tls.crt
    key_path: /etc/webhook/certs/tls.key
otel_traces_export:
  endpoint: http://localhost:4317/v1/traces
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.Error(t, cfg.Validate())
}

func TestConfigRunsWithJustInjectorButNotWithoutOTLPEndpoint(t *testing.T) {
	userConfig := bytes.NewBufferString(`
injector:
  webhook:
    external_deployment_name: foo/bar
    port: 8443
    cert_path: /etc/webhook/certs/tls.crt
    key_path: /etc/webhook/certs/tls.key
  image_version: v1.0.0
`)
	cfg, err := LoadConfig(userConfig)
	require.NoError(t, err)
	require.Error(t, cfg.Validate())
}

func TestConfigRunsWithInjectorAndMetricsWithoutTraces(t *testing.T) {
	cfg := DefaultConfig()
	tracesEnabled := false
	metricsEnabled := true
	cfg.Injector.Webhook.ExternalWebhook = "foo/bar"
	cfg.Injector.ImageVersion = "v1.0.0"
	cfg.Injector.ExportedSignals.Traces = &tracesEnabled
	cfg.Injector.ExportedSignals.Metrics = &metricsEnabled
	cfg.OTELMetrics.MetricsEndpoint = "http://localhost:4318/v1/metrics"
	require.NoError(t, cfg.Validate())
}

func loadConfig(t *testing.T, env envMap) *Config {
	for k, v := range env {
		t.Setenv(k, v)
	}
	cfg, err := LoadConfig(nil)
	require.NoError(t, err)
	unsetOBIEnv(t)
	return cfg
}

func unsetOBIEnv(t *testing.T) {
	for _, env := range os.Environ() {
		if strings.HasPrefix(env, "OTEL_EBPF_") {
			require.NoError(t, os.Unsetenv(env[:strings.IndexByte(env, '=')]))
		}
	}
}
