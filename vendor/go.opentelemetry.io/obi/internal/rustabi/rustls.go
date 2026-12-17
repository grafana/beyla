// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// dwarf.go measures fixed library types in DWARF-enabled build fixtures.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"errors"
	"fmt"
	"slices"

	"golang.org/x/mod/semver"
)

const (
	readerType   = "rustls::conn::connection::Reader"
	commonType   = "rustls::common_state::CommonState"
	deframerType = "rustls::msgs::deframer::buffers::DeframerVecBuffer"
	clientType   = "rustls::conn::ConnectionCommon<rustls::client::client_conn::ClientConnectionData>"
	serverType   = "rustls::conn::ConnectionCommon<rustls::server::server_conn::ServerConnectionData>"
)

var (
	readerMeasurement = typeMeasurement{"rustls", readerType, []string{"rustls::conn::Reader"}, "", map[string]measuredField{
		"buffer": {[]string{"received_plaintext"}, rustWordSize},
	}}
	commonMeasurement = typeMeasurement{"rustls", commonType, []string{"rustls::conn::CommonState"}, "", map[string]measuredField{
		"plaintext": {[]string{"received_plaintext"}, 0},
		"sendable":  {[]string{"sendable_tls"}, 0},
		"decrypter": {[]string{"record_layer.message_decrypter.pointer"}, rustWordSize},
		"encrypter": {[]string{"record_layer.message_encrypter.pointer"}, rustWordSize},
	}}
	deframerMeasurement = typeMeasurement{"rustls", deframerType, []string{"rustls::msgs::deframer::DeframerVecBuffer"}, "", map[string]measuredField{
		"ptr":  {[]string{"buf.buf.inner.ptr.pointer"}, rustWordSize},
		"used": {[]string{"used"}, rustWordSize},
	}}
	clientMeasurement = connectionMeasurement(clientType)
	serverMeasurement = connectionMeasurement(serverType)
)

func connectionMeasurement(name string) typeMeasurement {
	return typeMeasurement{"rustls", name, nil, "core", map[string]measuredField{
		"common": {[]string{"core.common_state", "common_state"}, 0},
	}}
}

func rustlsTypes(versions []string) []typeMeasurement {
	specs := []typeMeasurement{readerMeasurement, commonMeasurement, clientMeasurement, serverMeasurement}
	if slices.ContainsFunc(versions, usesExternalDeframer) {
		return append(specs, deframerMeasurement)
	}

	return specs
}

func (d Database) HasRustlsOffsets(arch, version, variant string) bool {
	return d.HasLibraryOffsets(arch, "rustls", version, variant)
}

// SelectRustlsLayouts selects each Rustls library's offsets for the process architecture.
// Multiple linked versions must agree because a probe does not identify the owning crate version.
func SelectRustlsLayouts(build Build, database Database) (*Layouts, error) {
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

func usesExternalDeframer(version string) bool {
	return semver.Compare("v"+version, "v0.22.1") >= 0
}
