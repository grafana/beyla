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

func (e *rustExecutable) resolveLayouts(f *elf.File, build rustabi.Build, database rustabi.Database) {
	crates, err := rustabi.ReadCrates(f)
	if err != nil {
		// Private-layout probes need trustworthy crate metadata; Tokio task probes do not.
		e.tlsErr, e.hyperErr = err, err
		return
	}

	build.Crates = crates.Versions
	e.tlsErr = crates.SourceErrors["rustls"]
	if e.tlsErr == nil {
		e.tls, e.tlsErr = resolveRustlsConfig(build, database)
	}

	if e.probes.hasHyper {
		e.hyperErr = errors.Join(crates.SourceErrors["hyper"], crates.SourceErrors["tokio"])
		if e.hyperErr == nil {
			e.hyper, e.hyperErr = resolveHyperConfig(build, database)
		}
	}
}

func resolveRustlsConfig(build rustabi.Build, database rustabi.Database) (BpfRustlsConfigT, error) {
	layouts, err := rustabi.SelectRustlsLayouts(build, database)
	if err != nil {
		return BpfRustlsConfigT{}, err
	}
	return BpfRustlsConfigT{
		ReaderBuffer: layouts.ReaderBuffer, TlsCommon: layouts.TLSCommon,
		TlsDeframerPointer: layouts.TLSDeframerPointer, TlsDeframerUsed: layouts.TLSDeframerUsed,
		TlsPlaintext: layouts.TLSPlaintext, TlsDecrypter: layouts.TLSDecrypter, TlsEncrypter: layouts.TLSEncrypter,
		TlsSendable: layouts.TLSSendable, Enabled: layouts.RustlsEnabled, TlsExternalDeframer: layouts.TLSExternalDeframer,
	}, nil
}

func resolveHyperConfig(build rustabi.Build, database rustabi.Database) (*BpfRustHyperOffsetsT, error) {
	layouts, err := rustabi.SelectHyperLayouts(build, database)
	if err != nil {
		return nil, err
	}
	return &BpfRustHyperOffsetsT{
		SenderPointer: layouts.SenderPointer, ReceiverPointer: layouts.ReceiverPointer,
		SendPosition: layouts.SendPosition, ReceivePosition: layouts.ReceivePosition,
		UnboundedReceiverPointer: layouts.UnboundedReceiverPointer, ChannelReceiverPointer: layouts.ChannelReceiverPointer,
		ListSender: layouts.ListSender, ListReceivePosition: layouts.ListReceivePosition,
	}, nil
}
