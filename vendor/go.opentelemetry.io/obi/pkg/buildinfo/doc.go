// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package buildinfo holds the OBI Version and Revision. The build sets them
// with -ldflags -X, and they read "unset" otherwise. Programs that embed OBI
// can overwrite them at runtime.
package buildinfo // import "go.opentelemetry.io/obi/pkg/buildinfo"
