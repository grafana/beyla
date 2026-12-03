package beyla

import "time"

// GPUDeviceMetricsConfig is the v1 configuration of OBI's GPU device metrics.
// OBI accepts these settings only from config v2 and tags
// config.GPUDeviceMetrics out of its v1 loader. The exported fields match that
// struct so FromOBI and AsOBI copy them by name.
type GPUDeviceMetricsConfig struct {
	// Enabled is set by the "gpu" metrics feature in config v1, and by
	// capture.instrumentation.gpu.device_metrics.enabled in config v2.
	Enabled bool `yaml:"-" env:"-"`

	// Interval is the time between two readings of the GPUs.
	Interval time.Duration `yaml:"interval" env:"BEYLA_GPU_DEVICE_METRICS_INTERVAL" validate:"gt=0"`

	// DriverRoot is the host directory where the NVIDIA driver files are
	// installed. When empty, the driver is looked for in the loader search path
	// of the host and in the locations of the NVIDIA GPU Operator, GKE and the
	// NVIDIA container runtime.
	DriverRoot string `yaml:"driver_root" env:"BEYLA_GPU_DEVICE_METRICS_DRIVER_ROOT"`
}
