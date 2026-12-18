// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package expire stores metric values keyed by label values and drops the ones
// not accessed within a TTL. Expired entries are removed only when the caller runs
// DeleteExpired, and the clock is injected so tests control time.
package expire // import "go.opentelemetry.io/obi/pkg/export/expire"
