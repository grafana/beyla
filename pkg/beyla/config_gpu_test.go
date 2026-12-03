package beyla

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/cmd/obi/configbridge"
	obicfg "go.opentelemetry.io/obi/pkg/config"
)

func TestGPUMetricsWithoutDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name    string
		yaml    string
		enabled bool
	}{
		{name: "Prometheus", yaml: "prometheus_export:\n  port: 9400\n", enabled: true},
		{name: "OTLP", yaml: "otel_metrics_export:\n  endpoint: http://localhost:4318\n", enabled: true},
		{name: "Grafana", yaml: `
grafana:
  otlp:
    cloud_submit: [metrics]
    cloud_zone: prod-gb-south-0
    cloud_instance_id: "123"
    cloud_api_key: test
`, enabled: true},
		{name: "no exporter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigFile(strings.NewReader("metrics:\n  features: [gpu]\n"+tc.yaml), map[string]string{})
			require.NoError(t, err)
			assert.False(t, cfg.Enabled(FeatureAppO11y))
			// the "gpu" feature enables OBI's GPU device metrics, which only run with an exporter
			assert.True(t, cfg.AsOBI().GPUDevices.Enabled)
			assert.Equal(t, tc.enabled, cfg.GPUMetricsEnabled())
			if tc.enabled {
				assert.NoError(t, cfg.Validate())
			} else {
				assert.Error(t, cfg.Validate())
			}
		})
	}
}

func TestGPUMetricsWithNetwork(t *testing.T) {
	cfg, err := loadConfigFile(strings.NewReader(`
metrics:
  features: [gpu, network]
prometheus_export:
  port: 9400
`), map[string]string{})
	require.NoError(t, err)
	assert.True(t, cfg.Enabled(FeatureNetO11y))
	assert.True(t, cfg.GPUMetricsEnabled())
	assert.False(t, cfg.Enabled(FeatureAppO11y))
	assert.NoError(t, cfg.Validate())
}

func TestGPUMetricsDisabledWithoutFeature(t *testing.T) {
	cfg, err := loadConfigFile(strings.NewReader("prometheus_export:\n  port: 9400\n"), map[string]string{})
	require.NoError(t, err)
	assert.False(t, cfg.AsOBI().GPUDevices.Enabled)
	assert.False(t, cfg.GPUMetricsEnabled())
	assert.Error(t, cfg.Validate())
}

func TestGPUMetricsFromDiscoveryRuleFeature(t *testing.T) {
	cfg, err := loadConfigFile(strings.NewReader(`
discovery:
  instrument:
    - open_ports: 18080
      metrics:
        features: [application, gpu]
prometheus_export:
  port: 9400
`), map[string]string{})
	require.NoError(t, err)
	assert.True(t, cfg.GPUMetricsEnabled())
	assert.NoError(t, cfg.Validate())
}

func TestGPUDeviceMetricsSettings(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := loadConfigFile(strings.NewReader("metrics:\n  features: [gpu]\nprometheus_export:\n  port: 9400\n"), map[string]string{})
		require.NoError(t, err)
		assert.Equal(t, obicfg.GPUDeviceMetrics{Enabled: true, Interval: 30 * time.Second}, cfg.AsOBI().GPUDevices)
	})
	t.Run("YAML", func(t *testing.T) {
		cfg, err := loadConfigFile(strings.NewReader(`
metrics:
  features: [gpu]
prometheus_export:
  port: 9400
gpu_device_metrics:
  interval: 10s
  driver_root: /run/nvidia/driver
`), map[string]string{})
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())
		assert.Equal(t, obicfg.GPUDeviceMetrics{Enabled: true, Interval: 10 * time.Second, DriverRoot: "/run/nvidia/driver"},
			cfg.AsOBI().GPUDevices)
	})
	t.Run("environment", func(t *testing.T) {
		cfg, err := loadConfigFile(strings.NewReader("metrics:\n  features: [gpu]\nprometheus_export:\n  port: 9400\n"), map[string]string{
			"BEYLA_GPU_DEVICE_METRICS_INTERVAL":    "5s",
			"BEYLA_GPU_DEVICE_METRICS_DRIVER_ROOT": "/opt/nvidia",
		})
		require.NoError(t, err)
		assert.Equal(t, obicfg.GPUDeviceMetrics{Enabled: true, Interval: 5 * time.Second, DriverRoot: "/opt/nvidia"},
			cfg.AsOBI().GPUDevices)
	})
	t.Run("invalid interval", func(t *testing.T) {
		cfg, err := loadConfigFile(strings.NewReader(`
metrics:
  features: [gpu]
prometheus_export:
  port: 9400
gpu_device_metrics:
  interval: 0s
`), map[string]string{})
		require.NoError(t, err)
		assert.ErrorContains(t, cfg.Validate(), "gpu_device_metrics.interval")
	})
}

func TestGPUDeviceMetricsFromConfigV2(t *testing.T) {
	obiCfg, err := configbridge.LoadV2([]byte(`
file_format: "1.0"
meter_provider:
  readers:
    - pull:
        exporter:
          prometheus/development:
            port: 9400
extensions:
  obi:
    version: "2.0"
    capture:
      instrumentation:
        gpu:
          device_metrics:
            enabled: true
            interval: 15s
            driver_root: /opt/nvidia
`))
	require.NoError(t, err)

	cfg := FromOBI(obiCfg)
	assert.Equal(t, GPUDeviceMetricsConfig{Enabled: true, Interval: 15 * time.Second, DriverRoot: "/opt/nvidia"}, cfg.GPUDevices)
	assert.Equal(t, obiCfg.GPUDevices, cfg.AsOBI().GPUDevices)
	assert.True(t, cfg.GPUMetricsEnabled())
	assert.NoError(t, cfg.Validate())
}
