// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sysfs // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/sysfs"

import (
	"path/filepath"
	"time"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
)

// intelDevice reads the files of the i915 and xe drivers. See
// https://docs.kernel.org/gpu/i915.html and https://docs.kernel.org/gpu/xe/index.html
type intelDevice struct {
	info *gpuolly.Device
	card drmCard

	// Some GPUs only report the energy they consumed, so their power is
	// derived from the energy consumed between two samples.
	lastEnergy float64
	lastTime   time.Time
	now        func() time.Time
}

func newIntelDevice(card drmCard) *intelDevice {
	return &intelDevice{
		info: &gpuolly.Device{ID: card.pciAddress, Name: "Intel GPU " + card.pciID, Vendor: gpuolly.VendorIntel},
		card: card,
		now:  time.Now,
	}
}

func (d *intelDevice) Info() *gpuolly.Device { return d.info }

func (d *intelDevice) Sample() []gpuolly.Reading {
	out := sample{device: d.info}
	out.add(attributes.HWGPUSpeed, clockGraphics, d.graphicsClock())

	hw := d.card.hwmonPath
	if hw == "" {
		return out.readings
	}

	out.addTemperatures(hw)
	out.add(attributes.HWPowerLimit, limitMax, readScaled(filepath.Join(hw, "power1_max"), fromMicro))
	out.add(attributes.HWFanSpeed, "", readScaled(filepath.Join(hw, "fan1_input"), unchanged))

	// xe reports the energy of the card as energy1 and the one of the package as energy2.
	energy := readScaled(filepath.Join(hw, "energy1_input"), fromMicro)
	out.add(attributes.HWEnergy, "", energy)
	out.add(attributes.HWPower, "", d.power(hw, energy))

	return out.readings
}

func (d *intelDevice) graphicsClock() *float64 {
	return readFirstScaled(fromMHz,
		// i915 reports the frequencies in the card directory.
		filepath.Join(d.card.cardPath, "gt_act_freq_mhz"),
		filepath.Join(d.card.cardPath, "gt_cur_freq_mhz"),
		// xe reports them for each tile and GT.
		filepath.Join(d.card.devPath, "tile0", "gt0", "freq0", "act_freq"),
		filepath.Join(d.card.devPath, "tile0", "gt0", "freq0", "cur_freq"),
	)
}

func (d *intelDevice) power(hwmonPath string, energy *float64) *float64 {
	power := readFirstScaled(fromMicro, filepath.Join(hwmonPath, "power1_average"), filepath.Join(hwmonPath, "power1_input"))
	if power != nil || energy == nil {
		return power
	}

	return d.powerFromEnergy(*energy)
}

// powerFromEnergy returns nil for the first sample and when the energy counter restarted.
func (d *intelDevice) powerFromEnergy(energy float64) *float64 {
	now := d.now()
	lastEnergy, lastTime := d.lastEnergy, d.lastTime
	d.lastEnergy, d.lastTime = energy, now

	elapsed := now.Sub(lastTime).Seconds()
	if lastTime.IsZero() || elapsed <= 0 || energy < lastEnergy {
		return nil
	}

	return new((energy - lastEnergy) / elapsed)
}
