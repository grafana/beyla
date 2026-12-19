// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package timing bridges kernel monotonic timestamps from eBPF programs and Go wall-clock time.
// eBPF helpers such as bpf_ktime_get_ns read CLOCK_MONOTONIC, which measures
// nanoseconds since boot excluding suspend time and belongs to a different
// clock domain than Go's wall-clock time.Time. Use MonoTimeNow to read
// CLOCK_MONOTONIC directly, or KernelTime to convert an eBPF timestamp into
// wall-clock time.
package timing // import "go.opentelemetry.io/obi/pkg/ebpf/timing"
