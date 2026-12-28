// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package goexec helps analyzing Go executables
package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"errors"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
)

var (
	ErrNoInstrumentationPoints = errors.New("couldn't find any instrumentation point")
	ErrUnsupportedGoVersion    = errors.New("unsupported Go version")
)

type Offsets struct {
	// Funcs key: requested function name. Each value contains every resolved
	// canonical or vendored copy of that function.
	Funcs  map[string][]FuncOffsets
	Field  FieldOffsets
	ITypes map[string]uint64
	// ITypeHashes key: concrete type name. The itab hash identifies the type without its address,
	// which differs between the file and each process of a PIE executable.
	ITypeHashes map[string]uint32
}

type FuncOffsets struct {
	Symbol      string
	Start       uint64
	Returns     []uint64
	CallTargets []uint64
	PadStart    uint64
	PadOffset   uint64
}

type FieldOffsets map[GoOffset]any

// HasGoChannelOffsets reports whether all runtime.hchan offsets needed for Go channel
// span linking are available for an inspected executable.
func (o *Offsets) HasGoChannelOffsets() bool {
	if o == nil {
		return false
	}

	for _, field := range []GoOffset{
		HchanQcountPos,
		HchanDataqsizPos,
		HchanSendxPos,
		HchanRecvxPos,
	} {
		if _, ok := o.Field[field].(uint64); !ok {
			return false
		}
	}

	return true
}

// SupportsGoAutoSDKActivation reports whether an inspected executable has a
// supported ABI and every offset needed for Go Auto SDK span integration.
func (o *Offsets) SupportsGoAutoSDKActivation() bool {
	return o.supportsGoSDKActivation(AutoSDKActivationSupported, AutoSDKSpanContextPos)
}

func (o *Offsets) SupportsEmbeddedSDKActivation() bool {
	return o.supportsGoSDKActivation(EmbeddedSDKActivationSupported, EmbeddedSDKSpanContextPos)
}

func (o *Offsets) supportsGoSDKActivation(support, spanContext GoOffset) bool {
	if o == nil {
		return false
	}
	if supported, ok := o.Field[support].(uint64); !ok || supported != 1 {
		return false
	}

	for _, field := range []GoOffset{
		SpanContextTraceIDPos,
		SpanContextSpanIDPos,
		SpanContextTraceFlagsPos,
		spanContext,
	} {
		if _, ok := o.Field[field].(uint64); !ok {
			return false
		}
	}

	return true
}

// InspectOffsets gets the memory addresses/offsets of the instrumenting function, as well as the required
// parameters fields to be read from the eBPF code
func InspectOffsets(execElf *exec.FileInfo, funcs []string) (*Offsets, error) {
	if execElf == nil {
		return nil, errors.New("executable not found")
	}
	return inspectOffsets(execElf, newInspection(execElf.ELF()), funcs)
}

func inspectOffsets(execElf *exec.FileInfo, in *inspection, funcs []string) (*Offsets, error) {
	// Analyze executable ELF file and find instrumentation points
	found, err := in.instrumentationPoints(funcs)
	if err != nil {
		return nil, fmt.Errorf("finding instrumentation points: %w", err)
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%w in %s", ErrNoInstrumentationPoints, execElf.CmdExePath())
	}

	// check the offsets of the required fields from the method arguments
	structFieldOffsets, err := in.structMemberOffsets()
	if err != nil {
		return nil, fmt.Errorf("checking struct members in file %s: %w", execElf.ProExeLinkPath(), err)
	}

	itypes, err := in.findInterfaceImpls()
	if err != nil {
		slog.Warn("error reading itab section in Go program, manual spans will not work", "error", err)
	}

	return &Offsets{
		Funcs:       found,
		Field:       structFieldOffsets,
		ITypes:      itypes,
		ITypeHashes: in.itabHashes(itypes),
	}, nil
}
