// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const kprobePMUPath = "/sys/bus/event_source/devices/kprobe/"

var kprobePMUType = sync.OnceValues(func() (uint32, error) {
	return readPMUField("type", "%d")
})

var kretprobeBit = sync.OnceValues(func() (uint32, error) {
	return readPMUField("format/retprobe", "config:%d")
})

func readPMUField(field, format string) (uint32, error) {
	b, err := os.ReadFile(kprobePMUPath + field)
	if err != nil {
		return 0, err
	}

	var value uint32
	if _, err := fmt.Sscanf(string(b), format, &value); err != nil {
		return 0, fmt.Errorf("parsing kprobe PMU %s: %w", field, err)
	}

	return value, nil
}

type pmuEvent struct{ file *os.File }

func (e pmuEvent) Close() error {
	err := e.file.Close()
	if errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

// Cilium's kprobe API rejects the colon in module:symbol. Pass the exact name to the PMU.
var attachExactPMU = func(symbol string, prog *ebpf.Program, ret bool) (io.Closer, error) {
	eventType, err := kprobePMUType()
	if err != nil {
		return nil, err
	}

	name, err := unix.BytePtrFromString(symbol)
	if err != nil {
		return nil, err
	}

	var pin runtime.Pinner
	pin.Pin(name)
	defer pin.Unpin()
	attr := unix.PerfEventAttr{
		Type: eventType,
		Size: unix.PERF_ATTR_SIZE_VER1,
		Ext1: uint64(uintptr(unsafe.Pointer(name))),
	}

	if ret {
		bit, err := kretprobeBit()
		if err != nil {
			return nil, err
		}
		attr.Config = 1 << bit
	}

	fd, err := unix.PerfEventOpen(&attr, -1, 0, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("opening kprobe PMU event for %s: %w", symbol, err)
	}

	event := pmuEvent{os.NewFile(uintptr(fd), "kprobe")}
	err = unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD())
	runtime.KeepAlive(prog)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("attaching BPF program to %s: %w", symbol, err), event.Close())
	}

	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		return nil, errors.Join(fmt.Errorf("enabling kprobe PMU event for %s: %w", symbol, err), event.Close())
	}

	return event, nil
}
