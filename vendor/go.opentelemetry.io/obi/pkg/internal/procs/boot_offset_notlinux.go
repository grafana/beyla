// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import "time"

func BootOffset() time.Duration {
	return 0
}
