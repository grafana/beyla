// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import "golang.org/x/sys/unix"

// KernelDeviceNumber converts stat's device encoding to Linux's internal dev_t,
// as read from inode.i_sb.s_dev by BPF.
func KernelDeviceNumber(dev uint64) uint64 {
	const linuxMinorDeviceBits = 20
	return uint64(unix.Major(dev))<<linuxMinorDeviceBits | uint64(unix.Minor(dev))
}
