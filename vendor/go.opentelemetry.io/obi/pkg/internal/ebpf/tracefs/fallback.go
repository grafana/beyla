// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracefs // import "go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type ProbeType string

const (
	Uprobe ProbeType = "uprobe"
	Kprobe ProbeType = "kprobe"

	shutdownTimeoutMultiplier = 3
)

type AttachMode uint8

const (
	AttachModeIoctl AttachMode = iota
	AttachModeLink
)

type Options struct {
	Type ProbeType
	// Targets are kernel symbols or executable:offset[(ref_ctr_offset)] targets.
	Targets    []string
	PID        uint32
	Return     bool
	AttachMode AttachMode
	// Cookie is ignored with AttachModeIoctl
	Cookie uint64
}

var fallbackUsed atomic.Bool

var fallbackLogs = map[ProbeType]*struct{ success, failure sync.Once }{
	Uprobe: {},
	Kprobe: {},
}

// EffectiveShutdownTimeout allows for per-event RCU waits on older kernels
// which cannot remove tracefs probes as a group.
func EffectiveShutdownTimeout(configured time.Duration) time.Duration {
	if fallbackUsed.Load() {
		return shutdownTimeoutMultiplier * configured
	}
	return configured
}

type AttachFuncs[T io.Closer] struct {
	PMU     func() (T, error)
	TraceFS func() (T, error)
	// ResolvePMU retries an ambiguous kprobe name on the PMU.
	ResolvePMU func() (T, error)
}

func WithFallback[T io.Closer](kind ProbeType, attach AttachFuncs[T]) (T, error) {
	link, pmuErr := attach.PMU()
	if pmuErr == nil {
		return link, nil
	}

	if kind == Kprobe && attach.ResolvePMU != nil && errors.Is(pmuErr, unix.EADDRNOTAVAIL) {
		link, err := attach.ResolvePMU()
		if err != nil {
			return link, errors.Join(pmuErr, err)
		}

		return link, nil
	}

	if !errors.Is(pmuErr, unix.EACCES) {
		return link, pmuErr
	}

	slog.Debug("retrying probe through tracefs", "probe_type", kind, "error", pmuErr)
	link, traceErr := attach.TraceFS()
	if traceErr == nil {
		return link, nil
	}

	fallbackLogs[kind].failure.Do(func() {
		msg := "tracefs fallback failed"
		if errors.Is(traceErr, os.ErrPermission) {
			msg += "; ensure tracefs is writable (CAP_DAC_OVERRIDE may be required)"
		}
		slog.Error(msg, "probe_type", kind, "pmu_error", pmuErr, "error", traceErr)
	})

	var zero T
	return zero, errors.Join(pmuErr, traceErr)
}
