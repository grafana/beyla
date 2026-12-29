// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
)

func (p *Tracer) ResolveUprobeTarget(
	executable *link.Executable,
	executablePath string,
	offset uint64,
) (uint64, error) {
	if p == nil || executable == nil || p.bpfObjects.GoExecutableIdentityRequests == nil ||
		p.bpfObjects.ObiCaptureGoExecutableIdentity == nil {
		return 0, errors.New("go executable identity resolver is unavailable")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	thread, err := currentThreadKey()
	if err != nil {
		return 0, err
	}
	var target uint64
	if err := p.bpfObjects.GoExecutableIdentityRequests.Put(&thread, &target); err != nil {
		return 0, fmt.Errorf("requesting Go executable identity: %w", err)
	}
	defer func() {
		_ = p.bpfObjects.GoExecutableIdentityRequests.Delete(&thread)
	}()

	// This temporary link makes the kernel pass its real target inode to the
	// uprobe_register kprobe. The program is inert in the target process.
	temporaryProbe, err := uprobe.Attach(
		executable,
		executablePath,
		p.bpfObjects.ObiCaptureGoExecutableIdentity,
		uprobe.Options{Addresses: []uint64{offset}},
	)
	if err != nil {
		return 0, fmt.Errorf("registering temporary uprobe: %w", err)
	}
	defer temporaryProbe.Close()

	if err := p.bpfObjects.GoExecutableIdentityRequests.Lookup(&thread, &target); err != nil {
		return 0, fmt.Errorf("reading Go executable identity: %w", err)
	}
	if target == 0 {
		return 0, errors.New("the kernel did not report the Go executable identity")
	}

	return target, nil
}

// currentThreadKey matches current_thread_key() in gotracer.c
func currentThreadKey() (uint64, error) {
	info, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return 0, fmt.Errorf("reading the PID namespace of OBI: %w", err)
	}

	return info.Sys().(*syscall.Stat_t).Ino<<32 | uint64(unix.Gettid()), nil
}
