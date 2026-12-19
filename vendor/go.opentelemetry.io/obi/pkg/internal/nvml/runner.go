// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package nvml runs the embedded NVML helper, which reads the state of the
// NVIDIA GPUs of the host.
package nvml // import "go.opentelemetry.io/obi/pkg/internal/nvml"

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

// A sample of a host with many GPUs and processes does not fit the default scanner buffer.
const maxSampleBytes = 4 << 20

// RunnerConfig controls how the embedded NVML helper is executed.
type RunnerConfig struct {
	// Interval is the time between two samples.
	Interval time.Duration
	// HostRoot is the path where OBI sees the root filesystem of the host.
	HostRoot string
	// DriverRoot is the host directory where the NVIDIA driver files are
	// installed. When empty, the helper looks in the known locations.
	DriverRoot string
}

var (
	running sync.Map
	// starting counts the helpers that were forked and have no PID yet.
	starting atomic.Int64
)

// IsHelper reports whether pid, which is a child of the OBI process, is an
// NVML helper that OBI started, so that discovery skips it instead of
// instrumenting it as a workload of the host. A helper that is being started
// has no PID yet, so every child counts as one until it has.
func IsHelper(pid int) bool {
	if _, ok := running.Load(pid); ok {
		return true
	}

	return starting.Load() > 0
}

// readSamples passes to handle each sample that the helper wrote to r, one per line.
func readSamples(r io.Reader, handle func(sample.Sample)) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, maxSampleBytes)

	for scanner.Scan() {
		var s sample.Sample
		if err := json.Unmarshal(scanner.Bytes(), &s); err != nil {
			return fmt.Errorf("decoding an NVML sample: %w", err)
		}

		handle(s)
	}

	return scanner.Err()
}
