// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"debug/elf"
	_ "embed"
	"encoding/json"
	"errors"
	"sync"

	"go.opentelemetry.io/obi/internal/rustabi"
)

//go:embed rust_offsets.json
var rustOffsetData []byte

// All attachments share one decoded copy of the read-only ABI database.
var rustOffsetDatabase = sync.OnceValues(func() (rustabi.Database, error) {
	var database rustabi.Database
	err := json.Unmarshal(rustOffsetData, &database)
	return database, err
})

func resolveRustlsConfig(f *elf.File, build rustabi.Build, database rustabi.Database) (BpfRustlsConfigT, error) {
	crates, crateErr := rustabi.ReadCrates(f)
	build.Crates = crates
	layouts, layoutErr := rustabi.SelectLayouts(build, database)
	if err := errors.Join(crateErr, layoutErr); err != nil {
		return BpfRustlsConfigT{}, err
	}
	return BpfRustlsConfigT{
		ReaderBuffer: layouts.ReaderBuffer, TlsCommon: layouts.TLSCommon,
		TlsDeframerPointer: layouts.TLSDeframerPointer, TlsDeframerUsed: layouts.TLSDeframerUsed,
		TlsPlaintext: layouts.TLSPlaintext, TlsDecrypter: layouts.TLSDecrypter, TlsEncrypter: layouts.TLSEncrypter,
		TlsSendable: layouts.TLSSendable, Enabled: layouts.RustlsEnabled, TlsExternalDeframer: layouts.TLSExternalDeframer,
	}, nil
}
