// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metric // import "go.opentelemetry.io/obi/pkg/export/otel/metric"

import (
	"os"
	"reflect"
	"runtime"
	"slices"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"go.opentelemetry.io/obi/pkg/export/otel/metric/components/exemplar"
)

// exemplarFilter returns the configured filter, or the one named by the
// OTEL_METRICS_EXEMPLAR_FILTER environment variable when none is configured.
// It returns nil when no measurement can become an exemplar, so that no
// reservoir is allocated.
func exemplarFilter(configured exemplar.Filter, withoutSpanContext bool) exemplar.Filter {
	// https://github.com/open-telemetry/opentelemetry-specification/blob/d4b241f451674e8f611bb589477680341006ad2b/specification/configuration/sdk-environment-variables.md#exemplar
	const filterEnvKey = "OTEL_METRICS_EXEMPLAR_FILTER"

	filter := configured
	if filter == nil {
		switch os.Getenv(filterEnvKey) {
		case "always_on":
			filter = exemplar.AlwaysOnFilter
		case "always_off":
			return nil
		case "trace_based":
			fallthrough
		default:
			filter = exemplar.SampledFilter
		}
	}

	if isFilter(filter, exemplar.AlwaysOffFilter) {
		return nil
	}
	if withoutSpanContext && isFilter(filter, exemplar.SampledFilter) {
		return nil
	}
	return filter
}

// isFilter compares filters by identity, as the OTel Go SDK does, because Go
// functions are not comparable.
func isFilter(filter, want exemplar.Filter) bool {
	return reflect.ValueOf(filter).Pointer() == reflect.ValueOf(want).Pointer()
}

// reservoirFunc returns the appropriately configured exemplar reservoir
// creation func based on the passed InstrumentKind and filter. A nil filter
// drops every measurement without allocating a reservoir.
func reservoirFunc[N int64 | float64](agg sdkmetric.Aggregation, filter exemplar.Filter) func() exemplar.FilteredReservoir[N] {
	if filter == nil {
		return exemplar.Drop
	}

	// https://github.com/open-telemetry/opentelemetry-specification/blob/d4b241f451674e8f611bb589477680341006ad2b/specification/metrics/sdk.md#exemplar-defaults
	// Explicit bucket histogram aggregation with more than 1 bucket will
	// use AlignedHistogramBucketExemplarReservoir.
	a, ok := agg.(sdkmetric.AggregationExplicitBucketHistogram)
	if ok && len(a.Boundaries) > 0 {
		cp := slices.Clone(a.Boundaries)
		return func() exemplar.FilteredReservoir[N] {
			bounds := cp
			return exemplar.NewFilteredReservoir[N](filter, exemplar.Histogram(bounds))
		}
	}

	var n int
	if a, ok := agg.(sdkmetric.AggregationBase2ExponentialHistogram); ok {
		// Base2 Exponential Histogram Aggregation SHOULD use a
		// SimpleFixedSizeExemplarReservoir with a reservoir equal to the
		// smaller of the maximum number of buckets configured on the
		// aggregation or twenty (e.g. min(20, max_buckets)).
		n = min(int(a.MaxSize), 20)
	} else {
		// https://github.com/open-telemetry/opentelemetry-specification/blob/e94af89e3d0c01de30127a0f423e912f6cda7bed/specification/metrics/sdk.md#simplefixedsizeexemplarreservoir
		//   This Exemplar reservoir MAY take a configuration parameter for
		//   the size of the reservoir. If no size configuration is
		//   provided, the default size MAY be the number of possible
		//   concurrent threads (e.g. number of CPUs) to help reduce
		//   contention. Otherwise, a default size of 1 SHOULD be used.
		n = max(runtime.NumCPU(),
			// Should never be the case, but be defensive.
			1)
	}

	return func() exemplar.FilteredReservoir[N] {
		return exemplar.NewFilteredReservoir[N](filter, exemplar.FixedSize(n))
	}
}
