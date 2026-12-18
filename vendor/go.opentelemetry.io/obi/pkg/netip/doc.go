// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package netip picks the IP address that OBI reports for its own host: an
// explicit IP, the first non-loopback address of the local interfaces or of a
// named interface, or the source address of an outbound route.
// It is unrelated to the standard library net/netip package.
package netip // import "go.opentelemetry.io/obi/pkg/netip"
