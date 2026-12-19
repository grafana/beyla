// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"fmt"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

const zombieState = "Z"

// StartTime returns the process start time in clock ticks since boot, as
// reported by /proc/<pid>/stat. Together with the PID it identifies a process
// unambiguously, so callers can detect PID reuse.
func StartTime(pid app.PID) (uint64, error) {
	startTime, _, err := StartTimeAndTermination(pid)

	return startTime, err
}

func StartTimeAndTermination(pid app.PID) (uint64, bool, error) {
	proc, err := procfs.NewProc(int(pid))
	if err != nil {
		return 0, false, fmt.Errorf("opening process %d: %w", pid, err)
	}

	stat, err := proc.Stat()
	if err != nil {
		return 0, false, fmt.Errorf("reading stat of process %d: %w", pid, err)
	}

	// A zombie group leader may still have live worker threads.
	return stat.Starttime, stat.State == zombieState && stat.NumThreads == 1, nil
}
