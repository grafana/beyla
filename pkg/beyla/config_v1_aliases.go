package beyla

import (
	"fmt"
	"time"

	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/filter"
)

// v1RuntimeAliases contains additive Beyla v1 settings for runtime behavior that
// OBI currently exposes only through config v2. It is parsed alongside Config so
// fields hidden by OBI's frozen config-v1 schema remain first-party Beyla options.
type v1RuntimeAliases struct {
	EBPF          v1RuntimeEBPF          `yaml:"ebpf"`
	Metrics       v1RuntimeMetrics       `yaml:"metrics"`
	Traces        v1RuntimeTraces        `yaml:"otel_traces_export"`
	Attributes    v1RuntimeAttributes    `yaml:"attributes"`
	CloudMetadata v1RuntimeCloudMetadata `yaml:"cloud_metadata"`
	OTELMetrics   v1RuntimeOTELMetrics   `yaml:"otel_metrics_export"`
	Filters       v1RuntimeFilters       `yaml:"filter"`
}

type v1RuntimeEBPF struct {
	GoChannelLinks    *bool                      `yaml:"go_channel_links" env:"BEYLA_EBPF_GO_CHANNEL_LINKS"`
	CgroupFSPath      *string                    `yaml:"cgroup_fs_path" env:"BEYLA_EBPF_CGROUP_FS_PATH"`
	PayloadExtraction v1RuntimePayloadExtraction `yaml:"payload_extraction"`
}

type v1RuntimePayloadExtraction struct {
	HTTP v1RuntimeHTTPPayload `yaml:"http"`
}

type v1RuntimeHTTPPayload struct {
	AWS   v1RuntimeAWS   `yaml:"aws"`
	SQLPP v1RuntimeSQLPP `yaml:"sqlpp"`
	GenAI v1RuntimeGenAI `yaml:"genai"`
}

type v1RuntimeAWS struct {
	S3  *bool `yaml:"s3" env:"BEYLA_EBPF_HTTP_AWS_S3"`
	SQS *bool `yaml:"sqs" env:"BEYLA_EBPF_HTTP_AWS_SQS"`
	SNS *bool `yaml:"sns" env:"BEYLA_EBPF_HTTP_AWS_SNS"`
}

type v1RuntimeSQLPP struct {
	PreparedStatementsCacheSize *int `yaml:"prepared_statements_cache_size" env:"BEYLA_EBPF_HTTP_SQLPP_PREPARED_STATEMENTS_CACHE_SIZE"`
}

type v1RuntimeGenAI struct {
	Cohere v1RuntimeCohere `yaml:"cohere"`
}

type v1RuntimeCohere struct {
	Enabled *bool `yaml:"enabled" env:"BEYLA_EBPF_HTTP_GENAI_COHERE_ENABLED"`
}

type v1RuntimeMetrics struct {
	ConnectionInfoTTL *time.Duration      `yaml:"connection_info_ttl" env:"BEYLA_METRICS_CONNECTION_INFO_TTL"`
	TargetInfo        v1RuntimeTargetInfo `yaml:"target_info"`
}

type v1RuntimeTraces struct {
	HTTPRequestPhaseSpans *bool `yaml:"http_request_phase_spans" env:"BEYLA_HTTP_REQUEST_PHASE_SPANS"`
}

type v1RuntimeTargetInfo struct {
	Enabled *bool `yaml:"enabled" env:"BEYLA_METRICS_TARGET_INFO_ENABLED"`
}

type v1RuntimeAttributes struct {
	SensitiveQueryParams v1RuntimeSensitiveQueryParams `yaml:"sensitive_query_params"`
	Kubernetes           v1RuntimeKubernetesAttributes `yaml:"kubernetes"`
}

type v1RuntimeSensitiveQueryParams struct {
	Replacement *string `yaml:"replacement" env:"BEYLA_ATTRIBUTES_SENSITIVE_QUERY_PARAMS_REPLACEMENT"`
}

type v1RuntimeKubernetesAttributes struct {
	MetaCacheTLS v1RuntimeMetaCacheTLS `yaml:"meta_cache_tls"`
}

type v1RuntimeMetaCacheTLS struct {
	CAFile     *string `yaml:"ca_file" env:"BEYLA_ATTRIBUTES_KUBERNETES_META_CACHE_TLS_CA_FILE"`
	CertFile   *string `yaml:"cert_file" env:"BEYLA_ATTRIBUTES_KUBERNETES_META_CACHE_TLS_CERT_FILE"`
	KeyFile    *string `yaml:"key_file" env:"BEYLA_ATTRIBUTES_KUBERNETES_META_CACHE_TLS_KEY_FILE"`
	ServerName *string `yaml:"server_name" env:"BEYLA_ATTRIBUTES_KUBERNETES_META_CACHE_TLS_SERVER_NAME"`
}

type v1RuntimeCloudMetadata struct {
	DetectionEnabled *bool `yaml:"detection_enabled" env:"BEYLA_CLOUD_METADATA_DETECTION_ENABLED"`
}

type v1RuntimeOTELMetrics struct {
	ExemplarFilter *string `yaml:"exemplar_filter" env:"BEYLA_OTEL_METRICS_EXEMPLAR_FILTER"`
}

type v1RuntimeFilters struct {
	ApplicationByInstrumentation instrumentationFilters `yaml:"application_by_instrumentation" env:"BEYLA_FILTER_APPLICATION_BY_INSTRUMENTATION"`
}

type instrumentationFilters map[instrumentations.Instrumentation]filter.SignalAttributeFamilyConfig

// V1RuntimeAliasSchemaValues returns the exact parser types used for additive
// Beyla v1 aliases, so the config-schema generator can reflect the same source
// of truth as runtime loading without exposing those parser internals as Config
// fields.
func V1RuntimeAliasSchemaValues() []any {
	return []any{v1RuntimeAliases{}, v1V2RuntimeAliases{}}
}

func (f *instrumentationFilters) UnmarshalText(text []byte) error {
	return yaml.Unmarshal(text, f)
}

func (a v1RuntimeAliases) applyToConfig(cfg *Config) {
	a.applyEBPFAliases(cfg)
	a.applyMetricAliases(cfg)
	a.applyTraceAliases(cfg)
	a.applyAttributeAliases(cfg)
	a.applyEnrichmentAliases(cfg)
	a.applyFilterAliases(cfg)
}

func (a v1RuntimeAliases) applyEBPFAliases(cfg *Config) {
	if a.EBPF.GoChannelLinks != nil {
		cfg.EBPF.DisableGoChannelLinks = !*a.EBPF.GoChannelLinks
	}
	if a.EBPF.CgroupFSPath != nil {
		cfg.EBPF.CgroupFSPath = *a.EBPF.CgroupFSPath
	}
	aws := &cfg.EBPF.PayloadExtraction.HTTP.AWS
	if a.EBPF.PayloadExtraction.HTTP.AWS.S3 != nil ||
		a.EBPF.PayloadExtraction.HTTP.AWS.SQS != nil ||
		a.EBPF.PayloadExtraction.HTTP.AWS.SNS != nil {
		// The legacy aws.enabled switch is an umbrella. When any per-provider
		// alias is explicit, materialize its effective values and turn off the
		// umbrella so an explicit false can override it without affecting later
		// exporters or the other provider settings.
		s3, sqs, sns := aws.S3Enabled(), aws.SQSEnabled(), aws.SNSEnabled()
		if a.EBPF.PayloadExtraction.HTTP.AWS.S3 != nil {
			s3 = *a.EBPF.PayloadExtraction.HTTP.AWS.S3
		}
		if a.EBPF.PayloadExtraction.HTTP.AWS.SQS != nil {
			sqs = *a.EBPF.PayloadExtraction.HTTP.AWS.SQS
		}
		if a.EBPF.PayloadExtraction.HTTP.AWS.SNS != nil {
			sns = *a.EBPF.PayloadExtraction.HTTP.AWS.SNS
		}
		aws.Enabled, aws.S3, aws.SQS, aws.SNS = false, s3, sqs, sns
	}
	if a.EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize != nil {
		cfg.EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize = *a.EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize
	}
	if a.EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled != nil {
		cfg.EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled = *a.EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled
	}
}

func (a v1RuntimeAliases) applyMetricAliases(cfg *Config) {
	if a.Metrics.ConnectionInfoTTL != nil {
		ttl := *a.Metrics.ConnectionInfoTTL
		if ttl == 0 {
			ttl = export.DefaultConnectionInfoTTL
		}
		cfg.OTELMetrics.ConnectionInfoTTL = ttl
		cfg.Prometheus.ConnectionInfoTTL = ttl
	}
	if a.Metrics.TargetInfo.Enabled != nil {
		cfg.Metrics.DisableTargetInfo = !*a.Metrics.TargetInfo.Enabled
	}
}

func (a v1RuntimeAliases) applyTraceAliases(cfg *Config) {
	if a.Traces.HTTPRequestPhaseSpans != nil {
		cfg.Traces.DisableHTTPRequestPhaseSpans = !*a.Traces.HTTPRequestPhaseSpans
	}
}

func (a v1RuntimeAliases) applyAttributeAliases(cfg *Config) {
	if a.Attributes.SensitiveQueryParams.Replacement != nil {
		cfg.Attributes.SensitiveQueryParams.Replacement = a.Attributes.SensitiveQueryParams.Replacement
	}
	tls := a.Attributes.Kubernetes.MetaCacheTLS
	if tls.CAFile != nil {
		cfg.Attributes.Kubernetes.MetaCacheTLS.CAFile = *tls.CAFile
	}
	if tls.CertFile != nil {
		cfg.Attributes.Kubernetes.MetaCacheTLS.CertFile = *tls.CertFile
	}
	if tls.KeyFile != nil {
		cfg.Attributes.Kubernetes.MetaCacheTLS.KeyFile = *tls.KeyFile
	}
	if tls.ServerName != nil {
		cfg.Attributes.Kubernetes.MetaCacheTLS.ServerName = *tls.ServerName
	}
}

func (a v1RuntimeAliases) applyEnrichmentAliases(cfg *Config) {
	if a.CloudMetadata.DetectionEnabled != nil {
		cfg.CloudMetadata.DetectionEnabled = *a.CloudMetadata.DetectionEnabled
	}
	if a.OTELMetrics.ExemplarFilter != nil {
		cfg.OTELMetrics.ExemplarFilter = *a.OTELMetrics.ExemplarFilter
		cfg.Prometheus.ExemplarFilter = *a.OTELMetrics.ExemplarFilter
	}
}

func (a v1RuntimeAliases) applyFilterAliases(cfg *Config) {
	if a.Filters.ApplicationByInstrumentation != nil {
		cfg.Filters.ApplicationByInstrumentation = filter.InstrumentationAttributeFamilyConfig(a.Filters.ApplicationByInstrumentation)
	}
}

func (a v1RuntimeAliases) validate() error {
	if a.Metrics.ConnectionInfoTTL != nil && *a.Metrics.ConnectionInfoTTL < 0 {
		return fmt.Errorf("metrics.connection_info_ttl must not be negative")
	}
	if a.OTELMetrics.ExemplarFilter != nil {
		switch *a.OTELMetrics.ExemplarFilter {
		case "always_on", "always_off", "trace_based":
		default:
			return fmt.Errorf("otel_metrics_export.exemplar_filter must be one of always_on, always_off, or trace_based")
		}
	}
	return nil
}
