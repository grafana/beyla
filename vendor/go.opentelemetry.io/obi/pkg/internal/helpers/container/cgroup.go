// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package container // import "go.opentelemetry.io/obi/pkg/internal/helpers/container"

import "golang.org/x/sys/unix"

const (
	CgroupRoot   = "/sys/fs/cgroup"
	cgroup2Magic = 0x63677270
)

func IsCgroup2Mount(path string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false
	}
	return st.Type == cgroup2Magic
}
