// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
)

const cgroupV2Hybrid = container.CgroupRoot + "/unified"

var errNoCgroupV2 = errors.New("no cgroupv2 hierarchy found")

// cgroupV2Result holds either a path (tier 1/2) or an mfd (tier 3 anonymous
// mount). The mfd is kept open for the process lifetime by sync.OnceValue.
type cgroupV2Result struct {
	path string
	mfd  int
	err  error
}

var cgroupV2Once = sync.OnceValue(func() cgroupV2Result {
	log := slog.With("component", "ebpf.cgroupv2")
	if container.IsCgroup2Mount(container.CgroupRoot) {
		return cgroupV2Result{path: container.CgroupRoot, mfd: -1}
	}
	if container.IsCgroup2Mount(cgroupV2Hybrid) {
		return cgroupV2Result{path: cgroupV2Hybrid, mfd: -1}
	}
	mfd, err := fsmountCgroupV2()
	if err != nil {
		log.Warn("could not self-mount cgroupv2", "error", err)
		return cgroupV2Result{mfd: -1, err: errNoCgroupV2}
	}
	log.Info("self-mounted cgroup2 hierarchy via fsmount", "mfd", mfd)
	return cgroupV2Result{mfd: mfd}
})

// resolveCgroupV2 uses the configured hierarchy when one is given, so a host
// cgroup2 mounted outside /sys/fs/cgroup can be targeted from a container with
// its own cgroup namespace.
func resolveCgroupV2(cgroupPath string) cgroupV2Result {
	if cgroupPath == "" {
		return cgroupV2Once()
	}
	if !container.IsCgroup2Mount(cgroupPath) {
		return cgroupV2Result{mfd: -1, err: fmt.Errorf("%s is not a cgroupv2 mount", cgroupPath)}
	}
	return cgroupV2Result{path: cgroupPath, mfd: -1}
}

// fsmountCgroupV2 creates an anonymous cgroupv2 mount via fsopen+fsmount.
// The returned fd must stay open for the lifetime of any BPF link attached
// to it. Works on read-only filesystems; leaves no entry in /proc/mounts.
func fsmountCgroupV2() (int, error) {
	fsfd, err := unix.Fsopen("cgroup2", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return -1, err
	}
	defer unix.Close(fsfd)
	if err := unix.FsconfigCreate(fsfd); err != nil {
		return -1, err
	}
	return unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, 0)
}

// AttachCgroupSockOps attaches a sockops program to the cgroupv2 hierarchy,
// hiding the path-vs-fd distinction between tier 1/2 and tier 3.
func AttachCgroupSockOps(prog *ebpf.Program, attach ebpf.AttachType) (link.Link, error) {
	return AttachCgroupSockOpsAtPath(prog, attach, "")
}

// AttachCgroupSockOpsAtPath uses the configured hierarchy, or auto-detects it when empty.
func AttachCgroupSockOpsAtPath(prog *ebpf.Program, attach ebpf.AttachType, cgroupPath string) (link.Link, error) {
	r := resolveCgroupV2(cgroupPath)
	if r.err != nil {
		return nil, r.err
	}
	if r.path != "" {
		return link.AttachCgroup(link.CgroupOptions{
			Path:    r.path,
			Program: prog,
			Attach:  attach,
		})
	}
	return link.AttachRawLink(link.RawLinkOptions{
		Target:  r.mfd,
		Program: prog,
		Attach:  attach,
	})
}
