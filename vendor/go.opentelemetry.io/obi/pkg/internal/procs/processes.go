// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"fmt"
	"os"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

// ExePath keeps the not-found error that procfs hides, which kernel threads return.
func ExePath(pid app.PID) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
}

func PIDs() ([]app.PID, error) {
	all, err := procfs.AllProcs()
	if err != nil {
		return nil, err
	}

	pids := make([]app.PID, 0, len(all))
	for _, p := range all {
		pids = append(pids, app.PID(p.PID))
	}

	return pids, nil
}

func Children(pid app.PID) ([]app.PID, error) {
	all, err := procfs.AllProcs()
	if err != nil {
		return nil, err
	}

	var children []app.PID
	for _, p := range all {
		stat, err := p.Stat()
		if err == nil && app.PID(stat.PPID) == pid {
			children = append(children, app.PID(p.PID))
		}
	}

	return children, nil
}
