package beyla

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	obisvc "go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/obi"

	"github.com/grafana/beyla/v3/pkg/services"
)

const (
	filesV1Base = `
log_level: debug
discovery:
  poll_interval: 3s
  instrument:
    - open_ports: 8080
prometheus_export:
  port: 8999
  path: /internal/metrics
grafana:
  otlp:
    cloud_zone: prod-eu-west-0
`
	// log_level is set to its default value, which must still override the previous file.
	filesV1Override = `
log_level: info
prometheus_export:
  port: 9000
`
	filesV2PollInterval = `
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        poll_interval: 7s
`
	filesV2Logging = `
file_format: "1.0"
log_level: warn
extensions:
  obi:
    version: "2.0"
    daemon:
      logging:
        format: json
`
)

func loadFiles(t *testing.T, contents ...string) (*Config, bool, error) {
	t.Helper()
	files := make([]ConfigFile, 0, len(contents))
	for _, content := range contents {
		files = append(files, ConfigFile{Path: t.Name(), Data: []byte(content)})
	}
	return LoadConfigFiles(files)
}

func TestLoadConfigFiles_NoFiles(t *testing.T) {
	cfg, isV2, err := loadFiles(t)
	require.NoError(t, err)
	assert.False(t, isV2)

	def, err := LoadConfig(nil)
	require.NoError(t, err)
	assert.Equal(t, def, cfg)
}

func TestLoadConfigFilesRustAndGoNamespaceOptions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		v1            string
		env           map[string]string
		wantRust      bool
		wantNamespace bool
	}{
		{name: "defaults", wantRust: true, wantNamespace: true},
		{
			name: "yaml enables options",
			v1: `rust:
  enabled: true
discovery:
  infer_service_namespace: true
`,
			wantRust: true, wantNamespace: true,
		},
		{
			name: "yaml can explicitly disable options",
			v1: `rust:
  enabled: false
discovery:
  infer_service_namespace: false
`,
		},
		{
			name: "environment enables options",
			env: map[string]string{
				"BEYLA_RUST_ENABLED":                      "true",
				"BEYLA_DISCOVERY_INFER_SERVICE_NAMESPACE": "true",
			},
			wantRust: true, wantNamespace: true,
		},
		{
			name: "environment overrides yaml with false",
			v1: `rust:
  enabled: true
discovery:
  infer_service_namespace: true
`,
			env: map[string]string{
				"BEYLA_RUST_ENABLED":                      "false",
				"BEYLA_DISCOVERY_INFER_SERVICE_NAMESPACE": "false",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var files []ConfigFile
			if tc.v1 != "" {
				files = []ConfigFile{{Path: "v1.yaml", Data: []byte(tc.v1)}}
			}
			environment := tc.env
			if environment == nil {
				environment = map[string]string{}
			}
			cfg, isV2, err := loadConfigFiles(files, environment)
			require.NoError(t, err)
			require.False(t, isV2)
			assert.Equal(t, tc.wantRust, cfg.Rust.Enabled)
			assert.Equal(t, tc.wantNamespace, cfg.Discovery.InferGoServiceNamespace)

			obiCfg := cfg.AsOBI()
			assert.Equal(t, tc.wantRust, obiCfg.Rust.Enabled)
			assert.Equal(t, tc.wantNamespace, obiCfg.Discovery.InferGoServiceNamespace)
			roundTrip := FromOBI(obiCfg)
			assert.Equal(t, tc.wantRust, roundTrip.Rust.Enabled)
			assert.Equal(t, tc.wantNamespace, roundTrip.Discovery.InferGoServiceNamespace)
		})
	}
}

func TestLoadConfigFiles_V1Layers(t *testing.T) {
	cfg, isV2, err := loadFiles(t, filesV1Base, filesV1Override)
	require.NoError(t, err)
	assert.False(t, isV2)

	assertLogLevel(t, obi.LogLevelInfo, cfg.LogLevel)
	assert.Equal(t, 9000, cfg.Prometheus.Port)
	assert.Equal(t, "/internal/metrics", cfg.Prometheus.Path)
	assert.Equal(t, 3*time.Second, cfg.Discovery.PollInterval)
	assert.True(t, hasOpenPort(cfg, 8080))
	assert.Equal(t, "prod-eu-west-0", cfg.Grafana.OTLP.CloudZone)
	assert.Nil(t, cfg.V2ProtocolSelection())
}

func TestLoadConfigFiles_V2OverV1(t *testing.T) {
	cfg, isV2, err := loadFiles(t, filesV1Base, filesV1Override, filesV2PollInterval)
	require.NoError(t, err)
	assert.True(t, isV2)

	// defined in the v2 document
	assert.Equal(t, 7*time.Second, cfg.Discovery.PollInterval)
	// defined in the v1 files only
	assertLogLevel(t, obi.LogLevelInfo, cfg.LogLevel)
	assert.Equal(t, 9000, cfg.Prometheus.Port)
	assert.True(t, hasOpenPort(cfg, 8080))
	// config v2 can't represent it
	assert.Equal(t, "/internal/metrics", cfg.Prometheus.Path)
	// Beyla-only settings
	assert.Equal(t, "prod-eu-west-0", cfg.Grafana.OTLP.CloudZone)

	assert.NotNil(t, cfg.V2ProtocolSelection())
	assert.NotNil(t, cfg.CriteriaUpdates())
	require.NoError(t, cfg.Validate())

	// the v2 document only changes the properties that it defines
	v1, _, err := loadFiles(t, filesV1Base, filesV1Override)
	require.NoError(t, err)
	assert.Equal(t, []string{"discovery.poll_interval"}, v1.ChangedSettings(cfg))
}

// RuntimeToV2 exports these samplers as empty maps, which YAML omits unless they are marked.
func TestLoadConfigFiles_V2OverV1Samplers(t *testing.T) {
	for _, sampler := range []string{"always_on", "always_off", "parentbased_always_off", "traceidratio"} {
		t.Run(sampler, func(t *testing.T) {
			cfg, _, err := loadFiles(t, `
otel_traces_export:
  endpoint: http://tempo:4318
  sampler:
    name: `+sampler+`
    arg: "0.5"
`, filesV2PollInterval)
			require.NoError(t, err)
			assert.Equal(t, sampler, string(cfg.Traces.SamplerConfig.Name))
		})
	}
}

func TestLoadConfigFiles_V2Layers(t *testing.T) {
	cfg, isV2, err := loadFiles(t, filesV2PollInterval, filesV2Logging)
	require.NoError(t, err)
	assert.True(t, isV2)

	assert.Equal(t, 7*time.Second, cfg.Discovery.PollInterval)
	assertLogLevel(t, obi.LogLevelWarn, cfg.LogLevel)
	assert.Equal(t, obi.LogFormatJSON, cfg.LogFormat)

	// a single v2 document keeps the config v2 defaults
	single, _, err := loadFiles(t, filesV2Logging)
	require.NoError(t, err)
	assert.Equal(t, single.Discovery.PollInterval, DefaultConfig().Discovery.PollInterval)
	assert.True(t, single.AsOBI().Rust.Enabled)
	assert.True(t, single.AsOBI().Discovery.InferGoServiceNamespace)
	// Beyla-only settings keep the Beyla defaults
	assert.Equal(t, DefaultConfig().Processes, single.Processes)
}

func TestLoadConfigFiles_V1AfterV2(t *testing.T) {
	_, _, err := loadFiles(t, filesV2PollInterval, filesV1Base)
	require.ErrorContains(t, err, "a config v1 file can't follow a config v2 file")
}

func TestLoadConfigFiles_InvalidV2(t *testing.T) {
	_, _, err := loadFiles(t, filesV1Base, `
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    unknown_section: true
`)
	require.Error(t, err)
}

const filesV2PrometheusPort = `
file_format: "1.0"
meter_provider:
  readers:
    - pull:
        exporter:
          prometheus/development:
            port: 9300
extensions:
  obi:
    version: "2.0"
`

func TestLoadConfigFiles_Env(t *testing.T) {
	t.Setenv("OTEL_EBPF_PROMETHEUS_PORT", "9100")
	t.Setenv("GRAFANA_CLOUD_ZONE", "prod-us-east-0")

	for _, tc := range []struct {
		name  string
		files []string
		port  int
	}{
		{name: "v1", files: []string{filesV1Base, filesV1Override}, port: 9100},
		{name: "v2 over v1", files: []string{filesV1Base, filesV1Override, filesV2Logging}, port: 9100},
		// As in OBI, environment variables don't override the v2 documents
		{name: "v2 defines the property", files: []string{filesV1Base, filesV1Override, filesV2PrometheusPort}, port: 9300},
		{name: "v2 only", files: []string{filesV2PrometheusPort}, port: 9300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := loadFiles(t, tc.files...)
			require.NoError(t, err)
			assert.Equal(t, tc.port, cfg.Prometheus.Port)
			assert.Equal(t, tc.port, cfg.AsOBI().Prometheus.Port)
			// Beyla-only settings can't be defined in v2 documents
			assert.Equal(t, "prod-us-east-0", cfg.Grafana.OTLP.CloudZone)
		})
	}
}

func TestLoadConfigFiles_EnvSubstitution(t *testing.T) {
	t.Setenv("FILES_TEST_PORT", "9200")
	t.Setenv("FILES_TEST_FORMAT", "json")

	cfg, _, err := loadFiles(t, `
prometheus_export:
  port: ${FILES_TEST_PORT}
`, `
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    daemon:
      logging:
        format: $(FILES_TEST_FORMAT)
`)
	require.NoError(t, err)
	assert.Equal(t, 9200, cfg.Prometheus.Port)
	assert.Equal(t, obi.LogFormatJSON, cfg.LogFormat)
}

func assertLogLevel(t *testing.T, expected obi.LogLevel, actual string) {
	t.Helper()
	assert.Equal(t, string(expected), strings.ToUpper(actual))
}

// Checks the fixtures of TestMultipleConfigFiles in internal/test/integration.
func TestLoadConfigFiles_IntegrationFixtures(t *testing.T) {
	// as in docker-compose-multiple-configs.yml
	t.Setenv("OTEL_EBPF_PROMETHEUS_PORT", "1235")

	var files []ConfigFile
	for _, name := range []string{"beyla-config-v1.yml", "beyla-config-v2.yml"} {
		path := "../../internal/test/integration/configs/multiple-configs/" + name
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		files = append(files, ConfigFile{Path: path, Data: data})
	}

	cfg, isV2, err := LoadConfigFiles(files)
	require.NoError(t, err)
	require.True(t, isV2)
	require.NoError(t, cfg.Validate())

	assert.Equal(t, 8999, cfg.Prometheus.Port)
	assert.Equal(t, "/internal/metrics", cfg.Prometheus.Path)
	assert.Equal(t, []string{"/basic/:rnd"}, cfg.Routes.Patterns)

	matchesIdentity := func(rules obisvc.GlobDefinitionCriteria, name, namespace string) bool {
		return slices.ContainsFunc(rules, func(rule obisvc.GlobAttributes) bool {
			nameGlob := rule.Metadata[services.ServiceName]
			namespaceGlob := rule.Metadata[services.ServiceNamespace]
			return nameGlob != nil && namespaceGlob != nil && nameGlob.MatchString(name) && namespaceGlob.MatchString(namespace)
		})
	}
	include, exclude := cfg.Discovery.Instrument, cfg.Discovery.ExcludeInstrument
	require.Len(t, include, 2)
	require.Len(t, exclude, 1)
	assert.True(t, matchesIdentity(include, "testserver", "multiple-configs"))
	assert.True(t, matchesIdentity(include, "main", "other-namespace"))
	assert.False(t, matchesIdentity(include, "main", "multiple-configs"))
	assert.True(t, matchesIdentity(exclude, "testserver-preview", "multiple-configs"))
	assert.False(t, matchesIdentity(exclude, "testserver", "multiple-configs"))
	assert.False(t, hasOpenPort(cfg, 8380))
}
