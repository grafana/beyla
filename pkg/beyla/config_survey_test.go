package beyla

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/obi"

	servicesextra "github.com/grafana/beyla/v3/pkg/services"
)

func TestSurveySocketAppsConfig(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		cfg, err := LoadConfig(nil)
		require.NoError(t, err)
		assert.False(t, cfg.Discovery.Survey.SocketAppsEnabled())
	})
	t.Run("yaml", func(t *testing.T) {
		cfg, err := LoadConfig(strings.NewReader(`
discovery:
  survey:
    - exe_path: "*"
      socket_apps:
        enabled: true
        non_root: true
      k8s_namespace: "prod-*"
      k8s_pod_labels:
        app: "worker-*"
    - exe_path: "/opt/batch/*"
    - exe_path: "/opt/tools/*"
      socket_apps:
        enabled: false
`))
		require.NoError(t, err)
		require.Len(t, cfg.Discovery.Survey, 3)
		assert.True(t, cfg.Discovery.Survey.SocketAppsEnabled())
		assert.True(t, cfg.Discovery.Survey[0].SocketApps.Enabled)
		assert.True(t, cfg.Discovery.Survey[0].SocketApps.NonRoot)
		assert.False(t, cfg.Discovery.Survey[1].SocketApps.Enabled)
		assert.False(t, cfg.Discovery.Survey[1].SocketApps.NonRoot)
		assert.False(t, cfg.Discovery.Survey[2].SocketApps.Enabled)
		assert.False(t, cfg.Discovery.Survey[2].SocketApps.NonRoot)
		assert.True(t, cfg.Discovery.Survey[0].Path.MatchString("/app"))
		assert.True(t, cfg.Discovery.Survey[1].Path.MatchString("/opt/batch/job"))
		assert.NotContains(t, cfg.Discovery.Survey[0].Metadata, "socket_apps")
		require.Contains(t, cfg.Discovery.Survey[0].Metadata, "k8s_namespace")
		assert.True(t, cfg.Discovery.Survey[0].Metadata["k8s_namespace"].MatchString("prod-eu"))
		assert.True(t, cfg.Discovery.Survey[0].PodLabels["app"].MatchString("worker-1"))
		assert.True(t, cfg.Discovery.SurveyEnabled())
		assert.False(t, cfg.Discovery.AppDiscoveryEnabled())
		assert.Empty(t, cfg.AsOBI().Discovery.Instrument, "socket_apps must not enable instrumentation")
	})
	t.Run("ordinary survey does not enable watcher", func(t *testing.T) {
		cfg, err := LoadConfig(strings.NewReader(`
discovery:
  survey:
    - exe_path: "*"
    - exe_path: "/opt/batch/*"
      socket_apps:
        enabled: false
`))
		require.NoError(t, err)
		assert.True(t, cfg.Discovery.SurveyEnabled())
		assert.False(t, cfg.Discovery.Survey.SocketAppsEnabled())
	})
	t.Run("socket activity alone", func(t *testing.T) {
		cfg, err := LoadConfig(strings.NewReader(`
discovery:
  survey:
    - socket_apps:
        enabled: true
`))
		require.NoError(t, err)
		assert.True(t, cfg.Discovery.Survey.SocketAppsEnabled())
		assert.False(t, cfg.Discovery.Survey[0].SocketApps.NonRoot)
		assert.True(t, cfg.Discovery.SurveyEnabled())
		assert.Empty(t, cfg.AsOBI().Discovery.Instrument)
	})
	t.Run("OBI conversion", func(t *testing.T) {
		cfg := FromOBI(&obi.DefaultConfig)
		assert.Empty(t, cfg.Discovery.Survey)
		cfg.Discovery.Survey = servicesextra.SurveyDefinitionCriteria{{SocketApps: servicesextra.SocketAppSelector{Enabled: true}}}
		assert.NotPanics(t, func() { cfg.AsOBI() })
	})
}

func TestSurveyRetentionConfig(t *testing.T) {
	cfg, err := loadConfigFile(nil, map[string]string{})
	require.NoError(t, err)
	require.Zero(t, cfg.Discovery.SurveyRetention)

	const yaml = "discovery:\n  survey_retention: 30s\n"
	cfg, err = loadConfigFile(strings.NewReader(yaml), map[string]string{})
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, cfg.Discovery.SurveyRetention)

	cfg, err = loadConfigFile(strings.NewReader(yaml), map[string]string{
		"BEYLA_DISCOVERY_SURVEY_RETENTION": "2m",
	})
	require.NoError(t, err)
	require.Equal(t, 2*time.Minute, cfg.Discovery.SurveyRetention)
	overrideFromOBI(cfg, cfg.AsOBI())
	require.Equal(t, 2*time.Minute, cfg.Discovery.SurveyRetention)

	cfg.Discovery.SurveyRetention = -time.Second
	require.ErrorContains(t, cfg.Validate(), "discovery.survey_retention must be non-negative")
}
