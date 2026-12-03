// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package nvml // import "go.opentelemetry.io/obi/pkg/internal/nvml"

import "embed"

// make nvml-helper-build puts the helper in this directory, which otherwise holds only its .gitignore.
//
//go:embed all:embedded/arm64
var embeddedFiles embed.FS
