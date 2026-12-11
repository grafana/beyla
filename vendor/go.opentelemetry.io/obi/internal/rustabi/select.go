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

	"golang.org/x/mod/semver"
)

// SelectLayouts selects each library's offsets for the process architecture.
// Multiple linked versions must agree because a probe does not identify the owning crate version.
func SelectLayouts(build Build, database Database) (*Layouts, error) {
	build = database.InferBuild(build)
	if err := database.CheckCompiler(build); err != nil {
		return nil, err
	}

	if len(build.Crates["rustls"]) == 0 {
		return &Layouts{}, nil
	}

	if err := database.validateReferences(); err != nil {
		return &Layouts{}, err
	}

	records := map[string]TypeLayout{}
	for _, spec := range rustlsTypes(build.Crates["rustls"]) {
		record, err := selectType(build, database, spec)
		if err != nil {
			return &Layouts{}, err
		}
		records[spec.name] = record
	}

	reader, common := records[readerType], records[commonType]
	client, server := records[clientType], records[serverType]
	if client.Fields["common"] != server.Fields["common"] {
		return &Layouts{}, errors.New("rustls client and server CommonState offsets differ")
	}

	config := Layouts{
		ReaderBuffer: reader.Fields["buffer"], TLSCommon: client.Fields["common"],
		TLSPlaintext: common.Fields["plaintext"], TLSSendable: common.Fields["sendable"],
		TLSDecrypter: common.Fields["decrypter"], TLSEncrypter: common.Fields["encrypter"], RustlsEnabled: 1,
	}

	for _, version := range build.Crates["rustls"] {
		external := uint8(0)
		if usesExternalDeframer(version) {
			external = 1
		}
		if version != build.Crates["rustls"][0] && external != config.TLSExternalDeframer {
			return &Layouts{}, errors.New("linked Rustls versions use different deframer arguments")
		}
		config.TLSExternalDeframer = external
	}

	if config.TLSExternalDeframer != 0 {
		deframer := records[deframerType]
		config.TLSDeframerPointer, config.TLSDeframerUsed = deframer.Fields["ptr"], deframer.Fields["used"]
	}

	return &config, nil
}

var ErrAmbiguousRustlsFeatures = errors.New("rustls feature variants have different offsets")

func selectType(build Build, database Database, spec typeMeasurement) (TypeLayout, error) {
	versions := build.Crates[spec.library]
	if len(versions) == 0 {
		return TypeLayout{}, fmt.Errorf("cannot identify %s version", spec.library)
	}

	var selected TypeLayout
	for _, version := range versions {
		variants := RustlsFeatureVariants(version)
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

// RustlsFeatureVariants enumerates the flags affecting the measured buffered
// connection types, including secret_extraction from 0.20.7. std is required
// for Reader in 0.23; QUIC is unconditional from 0.22. Other features select
// implementations behind pointers or methods.
// New minors need a source audit before their variants can be measured safely.
func RustlsFeatureVariants(version string) []string {
	switch semver.MajorMinor("v" + version) {
	case "v0.20", "v0.21":
		variants := []string{"minimal", "tls12", "quic", "tls12-quic"}
		if semver.Compare("v"+version, "v0.20.7") >= 0 {
			variants = append(variants, "secret_extraction", "tls12-secret_extraction", "quic-secret_extraction", "tls12-quic-secret_extraction")
		}
		return variants
	case "v0.22", "v0.23":
		return []string{"minimal", "tls12"}
	default:
		return nil
	}
}

func validateType(record TypeLayout, spec typeMeasurement) error {
	for field := range spec.fields {
		offset, ok := record.Fields[field]
		if !ok || offset > maxRustFieldOffset-rustWordSize {
			return fmt.Errorf("missing or invalid recorded %s.%s offset", record.Type, field)
		}
	}

	return nil
}

func rustlsTypes(versions []string) []typeMeasurement {
	specs := []typeMeasurement{readerMeasurement, commonMeasurement, clientMeasurement, serverMeasurement}
	if slices.ContainsFunc(versions, usesExternalDeframer) {
		return append(specs, deframerMeasurement)
	}

	return specs
}

func usesExternalDeframer(version string) bool {
	return semver.Compare("v"+version, "v0.22.1") >= 0
}
