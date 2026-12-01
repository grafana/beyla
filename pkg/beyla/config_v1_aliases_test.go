package beyla

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
)

func TestLoadConfigFilesBeylaV1RuntimeAliases(t *testing.T) {
	data := []byte("trace_printer: text\nrust:\n  enabled: true\ndiscovery:\n  instrument:\n    - open_ports: 443\n  infer_service_namespace: true\nebpf:\n  go_channel_links: false\n  cgroup_fs_path: /sys/fs/cgroup\nmetrics:\n  features: [stats_tcp_resets]\n  connection_info_ttl: 7m\n  target_info:\n    enabled: false\nattributes:\n  use_v2_selection: true\n  sensitive_query_params:\n    replacement: '[masked]'\n  kubernetes:\n    meta_cache_tls:\n      ca_file: /etc/beyla/ca.crt\ncloud_metadata:\n  detection_enabled: false\notel_metrics_export:\n  exemplar_filter: always_on\n")
	cfg, isV2, err := loadConfigFiles([]ConfigFile{{Path: "v1.yaml", Data: data}}, nil)
	require.NoError(t, err)
	require.False(t, isV2)
	require.NoError(t, cfg.Validate())
	obiCfg := cfg.AsOBI()
	require.True(t, cfg.Rust.Enabled)
	require.True(t, cfg.Discovery.InferGoServiceNamespace)
	require.Equal(t, "/etc/beyla/ca.crt", cfg.Attributes.Kubernetes.MetaCacheTLS.CAFile,
		"component initialization reads the first-party Beyla config directly")
	require.True(t, obiCfg.Rust.Enabled)
	require.True(t, obiCfg.Discovery.InferGoServiceNamespace)
	require.True(t, obiCfg.EBPF.DisableGoChannelLinks)
	require.Equal(t, "/sys/fs/cgroup", obiCfg.EBPF.CgroupFSPath)
	require.NotZero(t, obiCfg.Metrics.Features&export.FeatureStatsTCPResets)
	require.Equal(t, 7*time.Minute, obiCfg.OTELMetrics.ConnectionInfoTTL)
	require.Equal(t, 7*time.Minute, obiCfg.Prometheus.ConnectionInfoTTL)
	require.True(t, obiCfg.Metrics.DisableTargetInfo)
	require.True(t, obiCfg.Attributes.UseV2Selection)
	require.Equal(t, "[masked]", *obiCfg.Attributes.SensitiveQueryParams.Replacement)
	require.Equal(t, "/etc/beyla/ca.crt", obiCfg.Attributes.Kubernetes.MetaCacheTLS.CAFile)
	require.False(t, obiCfg.CloudMetadata.DetectionEnabled)
	require.Equal(t, "always_on", obiCfg.OTELMetrics.ExemplarFilter)
}

func TestLoadConfigFilesBeylaV1RuntimeAliasEnvironmentAndV2Precedence(t *testing.T) {
	base := ConfigFile{Path: "v1.yaml", Data: []byte("trace_printer: text\ndiscovery:\n  instrument:\n    - open_ports: 443\nebpf:\n  go_channel_links: true\nmetrics:\n  connection_info_ttl: 2m\n")}
	env := map[string]string{
		"BEYLA_EBPF_GO_CHANNEL_LINKS":                          "false",
		"BEYLA_METRICS_CONNECTION_INFO_TTL":                    "3m",
		"OTEL_EBPF_METRICS_FEATURES":                           "stats_tcp_resets",
		"BEYLA_DISCOVERY_INFER_SERVICE_NAMESPACE":              "true",
		"BEYLA_RUST_ENABLED":                                   "true",
		"BEYLA_EBPF_CGROUP_FS_PATH":                            "/sys/fs/cgroup",
		"BEYLA_EBPF_HTTP_AWS_S3":                               "true",
		"BEYLA_EBPF_HTTP_AWS_SQS":                              "true",
		"BEYLA_EBPF_HTTP_AWS_SNS":                              "true",
		"BEYLA_EBPF_HTTP_GENAI_COHERE_ENABLED":                 "true",
		"BEYLA_EBPF_HTTP_SQLPP_PREPARED_STATEMENTS_CACHE_SIZE": "81",
		"BEYLA_METRICS_TARGET_INFO_ENABLED":                    "false",
		"BEYLA_ATTRIBUTES_USE_V2_SELECTION":                    "true",
		"BEYLA_ATTRIBUTES_SENSITIVE_QUERY_PARAMS_REPLACEMENT":  "[env-masked]",
		"BEYLA_ATTRIBUTES_KUBERNETES_META_CACHE_TLS_CA_FILE":   "/etc/beyla/env-ca.crt",
		"BEYLA_CLOUD_METADATA_DETECTION_ENABLED":               "false",
		"BEYLA_OTEL_METRICS_EXEMPLAR_FILTER":                   "always_on",
		"BEYLA_FILTER_APPLICATION_BY_INSTRUMENTATION":          `{"http":{"traces":{"method":{"match":"GET"}}}}`,
	}
	cfg, isV2, err := loadConfigFiles([]ConfigFile{base}, env)
	require.NoError(t, err)
	require.False(t, isV2)
	require.True(t, cfg.AsOBI().EBPF.DisableGoChannelLinks)
	require.Equal(t, 3*time.Minute, cfg.AsOBI().OTELMetrics.ConnectionInfoTTL)
	require.NotZero(t, cfg.AsOBI().Metrics.Features&export.FeatureStatsTCPResets)
	require.True(t, cfg.AsOBI().Discovery.InferGoServiceNamespace)
	require.True(t, cfg.AsOBI().Rust.Enabled)
	require.Equal(t, "/sys/fs/cgroup", cfg.AsOBI().EBPF.CgroupFSPath)
	require.True(t, cfg.AsOBI().EBPF.PayloadExtraction.HTTP.AWS.S3)
	require.True(t, cfg.AsOBI().EBPF.PayloadExtraction.HTTP.AWS.SQS)
	require.True(t, cfg.AsOBI().EBPF.PayloadExtraction.HTTP.AWS.SNS)
	require.True(t, cfg.AsOBI().EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled)
	require.Equal(t, 81, cfg.AsOBI().EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize)
	require.True(t, cfg.AsOBI().Metrics.DisableTargetInfo)
	require.True(t, cfg.AsOBI().Attributes.UseV2Selection)
	require.Equal(t, "[env-masked]", *cfg.AsOBI().Attributes.SensitiveQueryParams.Replacement)
	require.Equal(t, "/etc/beyla/env-ca.crt", cfg.AsOBI().Attributes.Kubernetes.MetaCacheTLS.CAFile)
	require.False(t, cfg.AsOBI().CloudMetadata.DetectionEnabled)
	require.Equal(t, "always_on", cfg.AsOBI().OTELMetrics.ExemplarFilter)
	require.Contains(t, cfg.AsOBI().Filters.ApplicationByInstrumentation, instrumentations.InstrumentationHTTP)

	v2 := ConfigFile{Path: "v2.yaml", Data: []byte("file_format: \"1.0\"\nextensions:\n  obi:\n    version: \"2.0\"\n    capture:\n      runtimes:\n        go:\n          channel_links: false\n")}
	mixed, isV2, err := loadConfigFiles([]ConfigFile{base, v2}, map[string]string{
		"BEYLA_EBPF_GO_CHANNEL_LINKS":       "true",
		"BEYLA_METRICS_CONNECTION_INFO_TTL": "3m",
	})
	require.NoError(t, err)
	require.True(t, isV2)
	require.True(t, mixed.AsOBI().EBPF.DisableGoChannelLinks)
	require.Equal(t, 3*time.Minute, mixed.AsOBI().OTELMetrics.ConnectionInfoTTL)

	pureV2, isV2, err := loadConfigFiles([]ConfigFile{v2}, map[string]string{
		"BEYLA_EBPF_GO_CHANNEL_LINKS":       "false",
		"BEYLA_ATTRIBUTES_USE_V2_SELECTION": "false",
		"BEYLA_ROUTES_INCOMING":             "not valid YAML [",
	})
	require.NoError(t, err)
	require.True(t, isV2)
	require.True(t, pureV2.AsOBI().EBPF.DisableGoChannelLinks)
	require.True(t, pureV2.AsOBI().Attributes.UseV2Selection,
		"standalone OBI v2 keeps its upstream default and ignores the Beyla v1 environment alias")
}

func TestLoadConfigFilesBeylaV1RuntimeAliasDefaults(t *testing.T) {
	cfg, isV2, err := loadConfigFiles(nil, map[string]string{"BEYLA_RUST_ENABLED": "false"})
	require.NoError(t, err)
	require.False(t, isV2)
	obiCfg := cfg.AsOBI()
	require.False(t, obiCfg.Rust.Enabled)
	require.False(t, obiCfg.Discovery.InferGoServiceNamespace)
	require.False(t, obiCfg.EBPF.DisableGoChannelLinks)
	require.False(t, obiCfg.Metrics.DisableTargetInfo)
	require.Equal(t, 15*time.Minute, obiCfg.OTELMetrics.ConnectionInfoTTL)
	require.Nil(t, obiCfg.Attributes.SensitiveQueryParams.Replacement)
	require.True(t, obiCfg.CloudMetadata.DetectionEnabled)
}

func TestLoadConfigV1AliasValidationMatchesPinnedOBI(t *testing.T) {
	validZeroTTL := ConfigFile{Path: "v1.yaml", Data: []byte("metrics:\n  connection_info_ttl: 0s\n")}
	cfg, _, err := loadConfigFiles([]ConfigFile{validZeroTTL}, nil)
	require.NoError(t, err)
	require.Equal(t, 15*time.Minute, cfg.AsOBI().OTELMetrics.ConnectionInfoTTL,
		"zero selects the pinned OBI default")

	negativeTTL := ConfigFile{Path: "v1.yaml", Data: []byte("metrics:\n  connection_info_ttl: -1s\n")}
	_, _, err = loadConfigFiles([]ConfigFile{negativeTTL}, nil)
	require.ErrorContains(t, err, "connection_info_ttl must not be negative")

	invalidExemplar := ConfigFile{Path: "v1.yaml", Data: []byte("otel_metrics_export:\n  exemplar_filter: sometimes\n")}
	_, _, err = loadConfigFiles([]ConfigFile{invalidExemplar}, nil)
	require.ErrorContains(t, err, "exemplar_filter must be one of")
}

func TestLoadConfigAWSProviderAliasOverridesUmbrella(t *testing.T) {
	cfg, err := LoadConfig(strings.NewReader(`trace_printer: text
discovery:
  instrument:
    - open_ports: 443
ebpf:
  payload_extraction:
    http:
      aws:
        enabled: true
        s3: false
`))
	require.NoError(t, err)
	aws := cfg.AsOBI().EBPF.PayloadExtraction.HTTP.AWS
	require.False(t, aws.S3Enabled(), "an explicit false provider alias overrides the legacy umbrella")
	require.True(t, aws.SQSEnabled(), "unmentioned providers keep the legacy umbrella value")
	require.True(t, aws.SNSEnabled(), "unmentioned providers keep the legacy umbrella value")
}

func TestLoadConfigV1AliasCanClearLayeredTLSValue(t *testing.T) {
	cfg, _, err := loadConfigFiles([]ConfigFile{
		{Path: "base.yaml", Data: []byte("attributes:\n  kubernetes:\n    meta_cache_tls:\n      ca_file: /etc/beyla/ca.crt\n")},
		{Path: "override.yaml", Data: []byte("attributes:\n  kubernetes:\n    meta_cache_tls:\n      ca_file: ''\n")},
	}, nil)
	require.NoError(t, err)
	require.Empty(t, cfg.Attributes.Kubernetes.MetaCacheTLS.CAFile)
}

func TestLoadConfigComplexV1Aliases(t *testing.T) {
	cfg, err := LoadConfig(strings.NewReader(`trace_printer: text
discovery:
  capture_policy:
    default_action: include
  rules:
    - action: include
      match:
        process:
          language_glob: [go]
routes:
  incoming:
    patterns: ["/orders/{id}"]
  outgoing:
    ignored_patterns: ["/health"]
`))
	require.NoError(t, err)
	require.NotNil(t, cfg.V2ProtocolSelection(), "complex v1 aliases need OBI v2 runtime selection")

	obiCfg := cfg.AsOBI()
	require.Len(t, obiCfg.Discovery.Instrument, 2, "the v1 rule is represented alongside the OBI default selector")
	var foundRule bool
	for i := range obiCfg.Discovery.Instrument {
		foundRule = foundRule || obiCfg.Discovery.Instrument[i].Languages.IsSet()
	}
	require.True(t, foundRule)
	require.Equal(t, []string{"/orders/{id}"}, obiCfg.Routes.Directional.Incoming.Patterns)
	require.Equal(t, []string{"/health"}, obiCfg.Routes.Directional.Outgoing.IgnorePatterns)
}

func TestLoadConfigRejectsLegacySelectionWithV1CaptureRules(t *testing.T) {
	cfg, _, err := loadConfigFiles([]ConfigFile{{Path: "v1.yaml", Data: []byte(`discovery:
  instrument:
    - open_ports: 443
  rules:
    - action: include
      match:
        process:
          language_glob: [go]
`)}}, nil)
	require.Nil(t, cfg)
	require.ErrorContains(t, err, "discovery.rules selects the OBI v2 rule mode")

	cfg, _, err = loadConfigFiles(nil, map[string]string{
		"BEYLA_OPEN_PORT": "443",
		"BEYLA_DISCOVERY_RULES": `- action: include
  match:
    process:
      language_glob: [go]`,
	})
	require.Nil(t, cfg)
	require.ErrorContains(t, err, "BEYLA_OPEN_PORT")
}

func TestLoadConfigCapturePolicyKeepsConverterErrorForIncompatibleOrder(t *testing.T) {
	_, _, err := loadConfigFiles([]ConfigFile{{Path: "v1.yaml", Data: []byte(`discovery:
  instrument:
    - open_ports: 443
  capture_policy:
    match_order: last_match_wins
`)}}, nil)
	require.ErrorContains(t, err, "cannot preserve runtime exclusion precedence")
}

func TestLoadConfigFilesV2DocumentOverridesComplexV1Aliases(t *testing.T) {
	v1 := ConfigFile{Path: "v1.yaml", Data: []byte(`trace_printer: text
routes:
  incoming:
    patterns: ["/from-v1"]
`)}
	v2 := ConfigFile{Path: "v2.yaml", Data: []byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      instrumentation:
        http:
          routes:
            incoming:
              patterns: ["/from-v2"]
`)}
	cfg, isV2, err := LoadConfigFiles([]ConfigFile{v1, v2})
	require.NoError(t, err)
	require.True(t, isV2)
	require.Equal(t, []string{"/from-v2"}, cfg.AsOBI().Routes.Directional.Incoming.Patterns)
}

func TestLoadConfigFilesComplexV1AliasEnvironment(t *testing.T) {
	cfg, isV2, err := loadConfigFiles(nil, map[string]string{
		"BEYLA_DISCOVERY_CAPTURE_POLICY": `default_action: include`,
		"BEYLA_DISCOVERY_RULES": `- action: include
  match:
    process:
      language_glob: [go]`,
		"BEYLA_ROUTES_INCOMING": `patterns: ["/from-env"]`,
	})
	require.NoError(t, err)
	require.False(t, isV2)
	require.NotNil(t, cfg.V2ProtocolSelection())
	require.Equal(t, []string{"/from-env"}, cfg.AsOBI().Routes.Directional.Incoming.Patterns)
	var foundLanguage bool
	for i := range cfg.AsOBI().Discovery.Instrument {
		foundLanguage = foundLanguage || cfg.AsOBI().Discovery.Instrument[i].Languages.IsSet()
	}
	require.True(t, foundLanguage)
}
