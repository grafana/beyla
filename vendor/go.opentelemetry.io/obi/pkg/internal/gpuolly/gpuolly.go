// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package gpuolly holds the readings that the metric exporters report for the
// GPUs of the host, whichever vendor backend they come from.
package gpuolly // import "go.opentelemetry.io/obi/pkg/internal/gpuolly"

import (
	"sync/atomic"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

// Values of the hw.vendor attribute.
const (
	VendorNVIDIA = "nvidia"
	VendorAMD    = "amd"
	VendorIntel  = "intel"
)

// Metric describes one of the GPU device metrics.
type Metric struct {
	Name        attributes.Name
	Description string
}

// Metrics lists every GPU device metric that OBI can report.
var Metrics = []Metric{
	{attributes.HWGPUUtilization, "Fraction of time the GPU spent on a task"},
	{attributes.HWGPUMemoryUsage, "GPU memory in use"},
	{attributes.HWGPUMemoryLimit, "Size of the GPU memory"},
	{attributes.HWGPUMemoryUtilization, "Fraction of the GPU memory in use"},
	{attributes.HWGPUMemoryControllerUtilization, "Fraction of time the GPU memory was being read or written"},
	{attributes.HWGPUSpeed, "Frequency of a clock of the GPU"},
	{attributes.HWPower, "Power that the GPU is drawing"},
	{attributes.HWPowerLimit, "Power that the GPU is allowed to draw"},
	{attributes.HWEnergy, "Energy that the GPU consumed since the driver was loaded"},
	{attributes.HWFanSpeed, "Speed of the fan of the GPU"},
	{attributes.HWFanSpeedRatio, "Speed of the fan of the GPU, as a fraction of its maximum speed"},
	{attributes.HWTemperature, "Temperature of a sensor of the GPU"},
	{attributes.HWTemperatureLimit, "Temperature at which the GPU slows down or shuts down"},
	{attributes.HWErrors, "Errors that the GPU hardware reported"},
	{attributes.HWStatus, "Whether the GPU is in each of its possible states"},
	{attributes.HWGPUClockThrottled, "Whether a reason is currently limiting the clocks of the GPU"},
	{attributes.HWGPUMemoryRemappedRows, "Memory rows that the GPU replaced with spare ones"},
	{attributes.HWGPUMemoryReserved, "GPU memory that the driver reserves for itself"},
	{attributes.HWGPUXidErrors, "Xid errors that the GPU driver reported since OBI started reading the GPU"},
	{attributes.ProcessGPUMemoryUsage, "GPU memory that an instrumented process is using"},
	{attributes.ProcessGPUUtilization, "Fraction of time the GPU spent on a task of an instrumented process"},
}

var metricsByName = func() map[string]attributes.Name {
	byName := make(map[string]attributes.Name, len(Metrics))
	for _, m := range Metrics {
		byName[m.Name.OTEL] = m.Name
	}
	return byName
}()

// Reading is one value of one GPU metric.
type Reading struct {
	Metric attributes.Name
	Value  float64
	Device *Device
	// Kind is the value of the attribute that tells apart the readings of one
	// metric, such as the task of a utilization reading.
	Kind string
	// Process is nil for the readings that describe a whole GPU.
	Process *Process
}

// Device identifies the GPU that a reading belongs to.
type Device struct {
	// ID is the NVML identifier of an NVIDIA GPU, such as "GPU-4dd8a2f9-...".
	// For the other vendors it is the identifier that the driver reports, or
	// the PCI address of the GPU when the driver reports none.
	ID            string
	Name          string
	Vendor        string
	DriverVersion string
}

// Process identifies the instrumented process that a reading belongs to.
type Process struct {
	PID            uint32
	ExecutableName string
	Service        svc.UID
	// Metadata holds the Kubernetes attributes of the process, if any.
	Metadata map[attr.Name]string
}

// Convert turns a sample of the NVML helper into readings. resolve returns
// the process with a host PID, or nil when OBI does not instrument it: the
// GPU usage of the other processes is not reported.
func Convert(s *sample.Sample, resolve func(pid uint32) *Process) []Reading {
	var readings []Reading
	for _, dev := range s.Devices {
		device := &Device{ID: dev.UUID, Name: dev.Name, Vendor: VendorNVIDIA, DriverVersion: s.DriverVersion}
		readings = appendReadings(readings, dev.Values, device, nil)
		for _, p := range dev.Processes {
			if process := resolve(p.PID); process != nil {
				readings = appendReadings(readings, p.Values, device, process)
			}
		}
	}
	return readings
}

func appendReadings(readings []Reading, values []sample.Value, device *Device, process *Process) []Reading {
	for _, v := range values {
		if metric, ok := metricsByName[v.Metric]; ok {
			readings = append(readings, Reading{Metric: metric, Value: v.Value, Device: device, Kind: v.Kind, Process: process})
		}
	}
	return readings
}

// Point is the value that an exporter reports for one or more readings.
type Point struct {
	// Reading is the first of the readings that the point merges.
	Reading *Reading
	Value   float64
}

// Group merges the readings of each metric that key maps to the same value,
// because an attribute selection can drop the attributes that tell two
// readings apart. Gauges keep the highest value and the others add up.
func Group[K comparable](readings []Reading, key func(*Reading) K) []Point {
	type groupKey struct {
		section attributes.Section
		key     K
	}

	index := map[groupKey]int{}
	var points []Point
	for i := range readings {
		r := &readings[i]
		k := groupKey{section: r.Metric.Section, key: key(r)}

		at, ok := index[k]
		switch {
		case !ok:
			index[k] = len(points)
			points = append(points, Point{Reading: r, Value: r.Value})
		case r.Metric.Type == attributes.InstrumentGauge:
			points[at].Value = max(points[at].Value, r.Value)
		default:
			points[at].Value += r.Value
		}
	}
	return points
}

// Source is one of the ways OBI reads the GPUs.
type Source int

const (
	// SourceNVML is the NVML helper, which reads the NVIDIA GPUs.
	SourceNVML Source = iota
	// SourceSysfs is the kernel sysfs, where OBI reads the AMD and Intel GPUs.
	SourceSysfs

	sourceCount
)

// Snapshot holds the most recent readings of each source, so that exporters
// can report them whenever they are collected.
type Snapshot struct {
	readings [sourceCount]atomic.Pointer[[]Reading]
}

func (s *Snapshot) Store(source Source, readings []Reading) {
	s.readings[source].Store(&readings)
}

func (s *Snapshot) Load() []Reading {
	var all []Reading
	for i := range s.readings {
		if readings := s.readings[i].Load(); readings != nil {
			all = append(all, *readings...)
		}
	}
	return all
}
