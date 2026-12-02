package beyla

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/beyla/v3/pkg/services"
)

func TestServiceIdentityConfig(t *testing.T) {
	flat := ConfigFile{Path: "flat.yml", Data: []byte(`service_name: global-name
service_namespace: global-namespace
discovery:
  instrument:
    - service_name: pay*
      service_namespace: shop
      name: reported
      namespace: reported-namespace
      open_ports: 8080
  exclude_instrument:
    - service_name: pay-test
prometheus_export:
  port: 9090
`)}
	v2 := ConfigFile{Path: "v2.yml", Data: []byte(`file_format: "1.0"
resource:
  attributes_list: service.name=v2-name,service.namespace=v2-namespace
meter_provider:
  readers:
    - pull:
        exporter:
          prometheus/development:
            port: 9090
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
        match_order: first_match_wins
      rules:
        - action: exclude
          match:
            process:
              service_name_glob: ["test-*"]
        - action: include
          match:
            process:
              service_name_glob: ["pay*", "orders"]
              service_namespace_glob: [shop]
              open_ports: "8080"
`)}
	cfg, _, err := loadConfigFiles([]ConfigFile{flat}, map[string]string{})
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	assert.Equal(t, "global-name", cfg.ServiceName)
	assert.Equal(t, "global-namespace", cfg.ServiceNamespace)
	require.Len(t, cfg.Discovery.Instrument, 1)
	assert.Equal(t, "reported", cfg.Discovery.Instrument[0].Name)
	assert.Equal(t, "reported-namespace", cfg.Discovery.Instrument[0].Namespace)
	assert.True(t, cfg.Discovery.Instrument[0].Metadata[services.ServiceName].MatchString("payment"))
	assert.True(t, cfg.Discovery.ExcludeInstrument[0].Metadata[services.ServiceName].MatchString("pay-test"))

	cfg, err = LoadRefreshConfig([]ConfigFile{flat}, map[string]string{
		"OTEL_SERVICE_NAME":       "env-name",
		"BEYLA_SERVICE_NAMESPACE": "env-namespace",
	})
	require.NoError(t, err)
	assert.Equal(t, "env-name", cfg.ServiceName)
	assert.Equal(t, "env-namespace", cfg.ServiceNamespace)
	require.Len(t, cfg.Discovery.Instrument, 1)
	assert.True(t, cfg.Discovery.Instrument[0].Metadata[services.ServiceName].MatchString("payment"))
	assert.True(t, cfg.Discovery.Instrument[0].Metadata[services.ServiceNamespace].MatchString("shop"))

	for _, files := range [][]ConfigFile{{v2}, {flat, v2}} {
		cfg, isV2, err := LoadConfigFiles(files)
		require.NoError(t, err)
		require.True(t, isV2)
		require.NoError(t, cfg.Validate())
		assert.Equal(t, "v2-name", cfg.ServiceName)
		assert.Equal(t, "v2-namespace", cfg.ServiceNamespace)
		require.Len(t, cfg.Discovery.Instrument, 1)
		rule := cfg.Discovery.Instrument[0]
		assert.True(t, rule.Metadata[services.ServiceName].MatchString("payment"))
		assert.True(t, rule.Metadata[services.ServiceName].MatchString("orders"))
		assert.True(t, rule.Metadata[services.ServiceNamespace].MatchString("shop"))
		assert.True(t, rule.OpenPorts.Matches(8080))
		require.Len(t, cfg.Discovery.ExcludeInstrument, 1)
		assert.True(t, cfg.Discovery.ExcludeInstrument[0].Metadata[services.ServiceName].MatchString("test-pay"))
	}
	path := filepath.Join(t.TempDir(), v2.Path)
	require.NoError(t, os.WriteFile(path, v2.Data, 0o600))
	var stderr bytes.Buffer
	_, status := RunConfigCommand([]string{"config", "validate", path}, io.Discard, &stderr)
	require.Zero(t, status, stderr.String())

	v2.Data = bytes.Replace(v2.Data, []byte("[shop]"), []byte("shop"), 1)
	_, _, err = LoadConfigFiles([]ConfigFile{v2})
	require.ErrorContains(t, err, "service_namespace_glob")
}

func TestServiceIdentityConfigCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	require.NoError(t, os.WriteFile(path, []byte(`discovery:
  instrument:
    - service_name: pay*
      service_namespace: shop
prometheus_export:
  port: 9090
`), 0o600))
	var out, stderr bytes.Buffer
	_, status := RunConfigCommand([]string{"config", "migrate", path}, &out, &stderr)
	require.Zero(t, status, stderr.String())
	assert.Contains(t, out.String(), "service_name_glob")
	assert.Contains(t, out.String(), "service_namespace_glob")
	require.NoError(t, os.WriteFile(path, out.Bytes(), 0o600))
	out.Reset()
	stderr.Reset()
	_, status = RunConfigCommand([]string{"config", "validate", path}, &out, &stderr)
	require.Zero(t, status, stderr.String())

	t.Setenv("BEYLA_TEST_NAME_GLOBS", "[payment]")
	require.NoError(t, os.WriteFile(path, []byte(`version: "2.0"
rules:
  - action: include
    match:
      process:
        service_name_glob: ${env:BEYLA_TEST_NAME_GLOBS}
`), 0o600))
	_, status = RunConfigCommand([]string{"config", "validate", "--mode=receiver", path}, &out, &stderr)
	require.Zero(t, status, stderr.String())
	t.Setenv("BEYLA_TEST_NAME_GLOBS", "[]")
	_, status = RunConfigCommand([]string{"config", "validate", "--mode=receiver", path}, &out, &stderr)
	require.NotZero(t, status)
	assert.Contains(t, stderr.String(), "service_name_glob")

	// An omitted predicate would broaden the migrated rule to every process on port 8080.
	require.NoError(t, os.WriteFile(path, []byte(`discovery:
  instrument: [{open_ports: 8080, service_name: null}]
prometheus_export: {port: 9090}
`), 0o600))
	out.Reset()
	stderr.Reset()
	_, status = RunConfigCommand([]string{"config", "migrate", "--allow-partial", path}, &out, &stderr)
	assert.Equal(t, 1, status)
	assert.Contains(t, stderr.String(), "nonempty service_name")
	assert.Empty(t, out.String())
}

func TestInvalidIdentitySelectors(t *testing.T) {
	for _, section := range []string{"instrument", "exclude_instrument", "default_exclude_instrument"} {
		for _, value := range []string{"null", `""`} {
			t.Run(section+"/"+value, func(t *testing.T) {
				cfg, _, err := LoadConfigFiles([]ConfigFile{{Data: []byte("discovery:\n  " + section + ":\n    - service_namespace: " + value + "\n")}})
				require.NoError(t, err)
				require.ErrorContains(t, cfg.Validate(), "nonempty service_namespace")
			})
		}
	}
	cfg, _, err := LoadConfigFiles([]ConfigFile{{Data: []byte("discovery:\n  survey:\n    - service_name: payment\n")}})
	require.NoError(t, err)
	require.ErrorContains(t, cfg.Validate(), "discovery.survey")
	for _, section := range []string{"instrument", "exclude_instrument"} {
		cfg, _, err := LoadConfigFiles([]ConfigFile{{Data: []byte("injector:\n  " + section + ":\n    - service_name: payment\n      k8s_namespace: production\n")}})
		require.NoError(t, err)
		require.ErrorContains(t, cfg.Validate(), "injector")
	}
}

func TestV2IdentityAliasesAndLayerReplacement(t *testing.T) {
	data := []byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
        match_order: first_match_wins
      rules:
        - action: include
          match:
            process: &payment
              service_name_glob: [payment]
        - action: include
          match:
            process:
              <<: *payment
              service_namespace_glob: [shop]
`)
	first := ConfigFile{Data: data}
	cfg, _, err := LoadConfigFiles([]ConfigFile{first})
	require.NoError(t, err)
	require.Len(t, cfg.Discovery.Instrument, 2)
	for _, rule := range cfg.Discovery.Instrument {
		require.Contains(t, rule.Metadata, services.ServiceName)
		assert.True(t, rule.Metadata[services.ServiceName].MatchString("payment"))
	}
	// V2's first-match policy reverses include priority in the native matcher.
	require.Contains(t, cfg.Discovery.Instrument[0].Metadata, services.ServiceNamespace)
	require.NotContains(t, cfg.Discovery.Instrument[1].Metadata, services.ServiceNamespace)
	next := ConfigFile{Data: []byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match:
            process:
              exe_path_glob: ["*python*"]
`)}
	cfg, _, err = LoadConfigFiles([]ConfigFile{first, next})
	require.NoError(t, err)
	require.Len(t, cfg.Discovery.Instrument, 1)
	assert.Empty(t, cfg.Discovery.Instrument[0].Metadata)
	assert.True(t, cfg.Discovery.Instrument[0].Path.MatchString("/usr/bin/python"))
}
