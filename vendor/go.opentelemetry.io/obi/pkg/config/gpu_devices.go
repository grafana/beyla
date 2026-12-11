// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package config // import "go.opentelemetry.io/obi/pkg/config"

import "time"

// GPUDeviceMetrics configures the metrics that describe the GPUs of the host.
// OBI reads the NVIDIA GPUs through the NVIDIA Management Library (NVML), and
// the AMD and Intel GPUs from sysfs.
type GPUDeviceMetrics struct {
	Enabled bool

	// Interval is the time between two readings of the GPUs.
	Interval time.Duration `validate:"gt=0"`

	// DriverRoot is the host directory where the NVIDIA driver files are
	// installed. When empty, OBI looks in the locations it knows.
	DriverRoot string
}
