// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sysfs // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/sysfs"

import (
	"path/filepath"
	"strconv"
	"strings"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
)

// amdDevice reads the files of the amdgpu driver. See
// https://docs.kernel.org/gpu/amdgpu/thermal.html and
// https://docs.kernel.org/gpu/amdgpu/driver-misc.html
type amdDevice struct {
	info *gpuolly.Device
	card drmCard
}

func newAMDDevice(card drmCard) *amdDevice {
	name := readString(filepath.Join(card.devPath, "product_name"))
	if name == "" {
		name = "AMD GPU " + card.pciID
	}

	id := readString(filepath.Join(card.devPath, "unique_id"))
	if id == "" {
		id = card.pciAddress
	}

	return &amdDevice{info: &gpuolly.Device{ID: id, Name: name, Vendor: gpuolly.VendorAMD}, card: card}
}

func (d *amdDevice) Info() *gpuolly.Device { return d.info }

func (d *amdDevice) Sample() []gpuolly.Reading {
	dev := d.card.devPath
	out := sample{device: d.info}

	out.add(attributes.HWGPUUtilization, taskGeneral, readScaled(filepath.Join(dev, "gpu_busy_percent"), fromPercent))
	out.add(attributes.HWGPUMemoryControllerUtilization, "", readScaled(filepath.Join(dev, "mem_busy_percent"), fromPercent))

	total := readScaled(filepath.Join(dev, "mem_info_vram_total"), unchanged)
	used := readScaled(filepath.Join(dev, "mem_info_vram_used"), unchanged)
	out.add(attributes.HWGPUMemoryLimit, "", total)
	out.add(attributes.HWGPUMemoryUsage, "", used)
	if used != nil && total != nil && *total > 0 {
		out.add(attributes.HWGPUMemoryUtilization, "", new(*used / *total))
	}

	corrected, uncorrected := amdRASErrors(dev)
	out.add(attributes.HWErrors, "corrected", corrected)
	out.add(attributes.HWErrors, "uncorrected", uncorrected)

	hw := d.card.hwmonPath
	if hw == "" {
		return out.readings
	}

	out.addTemperatures(hw)
	// Newer kernels and APUs only expose the instantaneous power.
	out.add(attributes.HWPower, "", readFirstScaled(fromMicro, filepath.Join(hw, "power1_average"), filepath.Join(hw, "power1_input")))
	out.add(attributes.HWPowerLimit, limitMax, readScaled(filepath.Join(hw, "power1_cap"), fromMicro))
	out.add(attributes.HWEnergy, "", readScaled(filepath.Join(hw, "energy1_input"), fromMicro))
	out.add(attributes.HWFanSpeed, "", readScaled(filepath.Join(hw, "fan1_input"), unchanged))
	addAMDClocks(&out, hw)

	return out.readings
}

// addAMDClocks reads the frequency files, which amdgpu labels sclk for the
// graphics clock and mclk for the memory clock.
func addAMDClocks(out *sample, hwmonPath string) {
	inputs, _ := filepath.Glob(filepath.Join(hwmonPath, "freq*_input"))
	for _, input := range inputs {
		switch readString(strings.TrimSuffix(input, "_input") + "_label") {
		case "sclk":
			out.add(attributes.HWGPUSpeed, clockGraphics, readScaled(input, unchanged))
		case "mclk":
			out.add(attributes.HWGPUSpeed, clockMemory, readScaled(input, unchanged))
		}
	}
}

// amdRASErrors adds up the error counters of every hardware block. Each
// ras/<block>_err_count file holds two lines, such as "ue: 0" and "ce: 1".
// It returns nil when the GPU has no error counters.
func amdRASErrors(devPath string) (corrected, uncorrected *float64) {
	files, _ := filepath.Glob(filepath.Join(devPath, "ras", "*_err_count"))
	for _, file := range files {
		for line := range strings.SplitSeq(readString(file), "\n") {
			key, value, _ := strings.Cut(line, ":")
			count, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			if err != nil {
				continue
			}

			switch strings.TrimSpace(key) {
			case "ce":
				corrected = addCount(corrected, count)
			case "ue":
				uncorrected = addCount(uncorrected, count)
			}
		}
	}

	return corrected, uncorrected
}

func addCount(total *float64, count int64) *float64 {
	if total == nil {
		return new(float64(count))
	}

	*total += float64(count)

	return total
}
