// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !(amd64 || arm64)

package nvml // import "go.opentelemetry.io/obi/pkg/internal/nvml"

import "embed"

var embeddedFiles embed.FS
