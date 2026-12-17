// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package export holds the configuration shared by the metric exporters: the
// Features bitmask of enabled metric families and the histogram bucket
// boundaries. The exporters themselves live in subpackages such as otel and
// prom.
package export // import "go.opentelemetry.io/obi/pkg/export"
