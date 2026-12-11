// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"time"

	"golang.org/x/sys/unix"
)

// BootOffset returns CLOCK_BOOTTIME minus CLOCK_MONOTONIC: the time the host has spent
// suspended. Adding it to a bpf_ktime_get_ns timestamp gives the clock of the process start
// times in /proc/<pid>/stat.
func BootOffset() time.Duration {
	var mono, boot unix.Timespec
	// boot is read second, so the gap between the reads can only make the offset larger
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono) != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return 0
	}
	return time.Duration(boot.Nano() - mono.Nano())
}
