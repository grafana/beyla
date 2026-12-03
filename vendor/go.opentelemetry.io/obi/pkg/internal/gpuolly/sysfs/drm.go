// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sysfs // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/sysfs"

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
)

// Factors that convert sysfs values to the units of the metrics.
const (
	fromPercent = 0.01
	fromMilli   = 1e-3
	fromMicro   = 1e-6
	fromMHz     = 1e6
	unchanged   = 1
)

// Values of the attributes that tell apart the readings of one metric.
const (
	taskGeneral   = "general"
	clockGraphics = "graphics"
	clockMemory   = "memory"
	limitMax      = "max"
)

// drmCard is a GPU that the kernel exposes as /sys/class/drm/cardN.
type drmCard struct {
	// cardPath is the card directory, such as /sys/class/drm/card0.
	cardPath string
	// devPath is the PCI device directory, such as /sys/class/drm/card0/device.
	devPath    string
	pciAddress string
	pciID      string
	driver     string
	// hwmonPath is empty when the driver exposes no hardware monitoring files.
	hwmonPath string
}

func drmCards(root string) []drmCard {
	drmClass := filepath.Join(root, "class", "drm")
	entries, err := os.ReadDir(drmClass)
	if err != nil {
		return nil
	}

	var cards []drmCard
	for _, entry := range entries {
		name := entry.Name()
		// Entries such as card0-DP-1 are the connectors of a card.
		if !strings.HasPrefix(name, "card") || strings.Contains(name, "-") {
			continue
		}

		cardPath := filepath.Join(drmClass, name)
		devPath := filepath.Join(cardPath, "device")
		uevent := readString(filepath.Join(devPath, "uevent"))
		card := drmCard{
			cardPath:   cardPath,
			devPath:    devPath,
			pciAddress: ueventValue(uevent, "PCI_SLOT_NAME"),
			pciID:      ueventValue(uevent, "PCI_ID"),
			driver:     ueventValue(uevent, "DRIVER"),
			hwmonPath:  firstHwmon(devPath),
		}
		if card.pciAddress == "" || card.driver == "" {
			continue
		}
		cards = append(cards, card)
	}

	return cards
}

func firstHwmon(devPath string) string {
	entries, err := os.ReadDir(filepath.Join(devPath, "hwmon"))
	if err != nil {
		return ""
	}

	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "hwmon") {
			return filepath.Join(devPath, "hwmon", entry.Name())
		}
	}

	return ""
}

func ueventValue(uevent, key string) string {
	for line := range strings.SplitSeq(uevent, "\n") {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return value
		}
	}

	return ""
}

// sample collects the values that a GPU reports.
type sample struct {
	device   *gpuolly.Device
	readings []gpuolly.Reading
}

// add adds a value, unless it is nil because the GPU does not report it.
func (s *sample) add(metric attributes.Name, kind string, value *float64) {
	if value != nil {
		s.readings = append(s.readings, gpuolly.Reading{Metric: metric, Kind: kind, Value: *value, Device: s.device})
	}
}

// addTemperatures reads every sensor, whose location is its label when it
// has one, as the "edge", "junction" and "mem" sensors of amdgpu.
func (s *sample) addTemperatures(hwmonPath string) {
	inputs, _ := filepath.Glob(filepath.Join(hwmonPath, "temp*_input"))
	for _, input := range inputs {
		sensor := strings.TrimSuffix(input, "_input")
		location := readString(sensor + "_label")
		if location == "" {
			location = filepath.Base(sensor)
		}

		s.add(attributes.HWTemperature, location, readScaled(input, fromMilli))
	}
}

// readScaled returns the number in a file, converted to the unit of its
// metric, or nil when the file does not hold one.
func readScaled(path string, factor float64) *float64 {
	value, err := strconv.ParseInt(readString(path), 10, 64)
	if err != nil {
		return nil
	}

	return new(float64(value) * factor)
}

// readFirstScaled reads the first of the files that holds a number.
func readFirstScaled(factor float64, paths ...string) *float64 {
	for _, path := range paths {
		if value := readScaled(path, factor); value != nil {
			return value
		}
	}

	return nil
}

func readString(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(data))
}
