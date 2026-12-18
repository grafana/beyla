// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// select.go assembles the process configuration from independently measured
// library types. Missing offsets leave compiler-only Tokio tracking available.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

var ErrAmbiguousRustlsFeatures = errors.New("rustls feature variants have different offsets")

func selectType(build Build, database Database, spec typeMeasurement) (TypeLayout, error) {
	versions := build.Crates[spec.library]
	if len(versions) == 0 {
		return TypeLayout{}, fmt.Errorf("cannot identify %s version", spec.library)
	}

	var selected TypeLayout
	for _, version := range versions {
		variants := []string{"default"}
		// Only for rustls we carry variants for the offsets because of multiple TLS implementations
		if spec.library == "rustls" {
			variants = RustlsFeatureVariants(version)
		}
		if len(variants) == 0 {
			return TypeLayout{}, fmt.Errorf("no audited Rustls feature variants for %s", version)
		}

		var firstVariant TypeLayout
		for _, variant := range variants {
			record, err := selectVariantType(build, database, spec, version, variant)
			if err != nil {
				return TypeLayout{}, err
			}

			if firstVariant.Type != "" && !maps.Equal(firstVariant.Fields, record.Fields) {
				return TypeLayout{}, fmt.Errorf("%w: %s %s", ErrAmbiguousRustlsFeatures, version, spec.name)
			}

			firstVariant = record
		}

		if selected.Type != "" && !maps.Equal(selected.Fields, firstVariant.Fields) {
			return TypeLayout{}, fmt.Errorf("conflicting recorded offsets for %s", spec.name)
		}

		selected = firstVariant
	}

	return selected, nil
}

func selectVariantType(build Build, database Database, spec typeMeasurement, version, variant string) (TypeLayout, error) {
	var selected TypeLayout
	for _, entry := range database.Libraries {
		if entry.Library != spec.library || entry.Variant != variant || !slices.Contains(entry.Versions, version) {
			continue
		}

		if !slices.ContainsFunc(entry.Builds, func(index int) bool { return database.Profiles[index].Arch == build.Arch }) {
			continue
		}

		for _, index := range entry.Types {
			record := database.Types[index]
			if record.Type != spec.name {
				continue
			}

			if err := validateType(record, spec); err != nil {
				return TypeLayout{}, err
			}

			if selected.Type != "" && !maps.Equal(selected.Fields, record.Fields) {
				return TypeLayout{}, fmt.Errorf("conflicting recorded offsets for %s", spec.name)
			}

			selected = record
		}
	}

	if selected.Type == "" {
		return TypeLayout{}, fmt.Errorf("no recorded offsets for %s %s %s variant %q on %s", spec.library, version, spec.name, variant, build.Arch)
	}

	return selected, nil
}
