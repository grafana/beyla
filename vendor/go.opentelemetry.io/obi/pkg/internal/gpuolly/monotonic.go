// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly // import "go.opentelemetry.io/obi/pkg/internal/gpuolly"

import "go.opentelemetry.io/obi/pkg/export/attributes"

// Monotonic keeps the counters of a GPU from going backwards when whatever
// counts them starts over: the NVML helper counts the Xid errors since it
// started, and a driver counts the energy and the PCIe replays since it was
// loaded. An exporter that turns a counter into a difference would otherwise
// report a negative one.
//
// It holds one entry per counter of each GPU, which a host has few of, and
// keeps them while OBI runs: a GPU that stops reporting a counter for a while
// must not lose what it counted before. Each source has its own Monotonic,
// which only the goroutine that samples that source uses.
type Monotonic struct {
	totals map[monotonicKey]monotonicTotal
}

type monotonicKey struct {
	device string
	metric attributes.Section
	kind   string
}

type monotonicTotal struct {
	// reported is the value that the source last reported.
	reported float64
	// before is what the previous sources of the counter reported in total.
	before float64
	// last is the reading that Apply returned, with the value it adjusted.
	last Reading
}

func NewMonotonic() *Monotonic {
	return &Monotonic{totals: map[monotonicKey]monotonicTotal{}}
}

// StartOver tells that the source of metric counts it from zero again, as the
// NVML helper does with the Xid errors when it restarts. Apply only sees a
// counter start over when its first value after that is lower than the last
// one before.
func (m *Monotonic) StartOver(metric attributes.Section) {
	for key, total := range m.totals {
		if key.metric == metric {
			total.before += total.reported
			total.reported = 0
			m.totals[key] = total
		}
	}
}

// Apply adds up the values that a counter reported before it started over, and
// repeats the counters that this sample leaves out, so that a GPU that stops
// answering, or a source that reports nothing while it restarts, neither
// removes what it counted from a total that merges several GPUs, nor ends the
// series of a counter that an exporter reports as a difference.
// The readings of the processes are left alone, as none of them is a counter.
func (m *Monotonic) Apply(readings []Reading) []Reading {
	sampled := make(map[monotonicKey]struct{}, len(m.totals))
	for i := range readings {
		r := &readings[i]
		if r.Metric.Type != attributes.InstrumentCounter || r.Process != nil {
			continue
		}

		key := monotonicKey{device: r.Device.ID, metric: r.Metric.Section, kind: r.Kind}
		total := m.totals[key]
		if r.Value < total.reported {
			total.before += total.reported
		}
		total.reported = r.Value

		r.Value += total.before

		total.last = *r
		m.totals[key] = total
		sampled[key] = struct{}{}
	}

	for key, total := range m.totals {
		if _, ok := sampled[key]; !ok {
			readings = append(readings, total.last)
		}
	}

	return readings
}
