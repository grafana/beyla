// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package sysfs reads the AMD and Intel GPUs of the host from the files that
// their kernel drivers expose in sysfs. NVIDIA GPUs are read through NVML
// instead, because their driver exposes next to nothing there.
package sysfs // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/sysfs"

import (
	"log/slog"

	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
)

// Device is a GPU that a vendor backend reads.
type Device interface {
	Info() *gpuolly.Device
	// Sample returns the values that the GPU reports now.
	Sample() []gpuolly.Reading
}

// Sampler reads every AMD and Intel GPU of the host.
type Sampler struct {
	root    string
	devices []Device
}

// NewSampler returns a Sampler that reads the sysfs mounted at root.
func NewSampler(root string) *Sampler {
	return &Sampler{root: root}
}

func (s *Sampler) Sample() []gpuolly.Reading {
	// A driver can be loaded after OBI starts.
	if len(s.devices) == 0 {
		s.devices = discover(s.root)
	}

	var readings []gpuolly.Reading
	for _, dev := range s.devices {
		readings = append(readings, dev.Sample()...)
	}

	return readings
}

func discover(root string) []Device {
	var devices []Device
	for _, card := range drmCards(root) {
		var dev Device
		switch card.driver {
		case "amdgpu":
			dev = newAMDDevice(card)
		case "i915", "xe":
			dev = newIntelDevice(card)
		default:
			continue
		}

		info := dev.Info()
		slog.Info("discovered GPU", "component", "gpuolly.sysfs",
			"vendor", info.Vendor, "name", info.Name, "id", info.ID, "driver", card.driver)
		devices = append(devices, dev)
	}

	return devices
}
