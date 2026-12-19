// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package attributes // import "go.opentelemetry.io/obi/pkg/export/attributes"

import "go.opentelemetry.io/obi/pkg/internal/otelenv"

type VarHandler func(k string, v string)

// ParseOTELResourceVariable reads a comma-separated key=value list, such as
// OTEL_RESOURCE_ATTRIBUTES, and calls handler for each pair in input order.
// Each pair splits on the first '='. Keys and values are trimmed, pairs without
// '=', a key or a value are skipped, and values are percent-decoded.
func ParseOTELResourceVariable(envVar string, handler VarHandler) {
	otelenv.ParseKeyValues(envVar, func(k, v string) { handler(k, otelenv.DecodeValue(v)) })
}
