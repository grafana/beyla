// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"

import (
	"errors"
	"io"
	"runtime"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
)

var attachPMU = func(symbol string, prog *ebpf.Program, ret bool) (io.Closer, error) {
	if ret {
		return link.Kretprobe(symbol, prog, nil)
	}
	return link.Kprobe(symbol, prog, nil)
}

var attachTraceFSEvent = tracefs.Attach

// Attach instruments one function entry or return, including when a livepatch shadows its name.
func Attach(symbol string, prog *ebpf.Program, ret bool) (io.Closer, error) {
	return tracefs.WithFallback(tracefs.Kprobe, tracefs.AttachFuncs[io.Closer]{
		PMU:     func() (io.Closer, error) { return attachPMU(symbol, prog, ret) },
		TraceFS: func() (io.Closer, error) { return attachNamedTraceFS(symbol, prog, ret) },
		ResolvePMU: func() (io.Closer, error) {
			symbols, err := readSymbols(kernelProbes.kallsyms, map[string]bool{symbol: true, syscallPrefix() + symbol: true})
			if err != nil {
				return nil, err
			}
			return kernelProbes.attachResolved(symbols.resolvePMUSymbol(symbol), prog, ret, symbols, attachTarget)
		},
	})
}

func attachTarget(target string, prog *ebpf.Program, ret bool) (io.Closer, error) {
	return tracefs.WithFallback(tracefs.Kprobe, tracefs.AttachFuncs[io.Closer]{
		PMU:     func() (io.Closer, error) { return attachExactPMU(target, prog, ret) },
		TraceFS: func() (io.Closer, error) { return attachTraceFS(target, prog, ret) },
	})
}

func attachTraceFS(target string, prog *ebpf.Program, ret bool) (io.Closer, error) {
	return attachTraceFSEvent(prog, tracefs.Options{
		Type: tracefs.Kprobe, Targets: []string{target}, Return: ret,
	})
}

func attachNamedTraceFS(symbol string, prog *ebpf.Program, ret bool) (io.Closer, error) {
	prefixed := syscallPrefix() + symbol
	lookupSyms := sync.OnceValues(func() (kallsyms, error) {
		return readSymbols(kernelProbes.kallsyms, map[string]bool{symbol: true, prefixed: true})
	})
	var errs error
	for name := symbol; ; name = prefixed {
		link, err := attachTraceFS(name, prog, ret)
		if err == nil {
			return link, nil
		}
		errs = errors.Join(errs, err)
		// The tracefs parser can turn an ambiguous or missing symbol into EINVAL.
		invalid := errors.Is(err, unix.EINVAL)
		tryPrefix := invalid || errors.Is(err, unix.ENOENT)
		if ambiguous := errors.Is(err, unix.EADDRNOTAVAIL); ambiguous || invalid {
			symbols, err := lookupSyms()
			switch {
			case err != nil:
				errs = errors.Join(errs, err)
			case len(symbols[name]) == 0:
				tryPrefix = true
			case ambiguous || symbols.ambiguousFunction(name):
				link, err := kernelProbes.attachResolved(name, prog, ret, symbols, attachTraceFS)
				if err == nil {
					return link, nil
				}
				return nil, errors.Join(errs, err)
			}
		}

		// Match Cilium's retry for syscall names such as sys_connect.
		if name == prefixed || !tryPrefix {
			return nil, errs
		}
	}
}

func syscallPrefix() string {
	switch runtime.GOARCH {
	case "amd64":
		return "__x64_"
	case "arm64":
		return "__arm64_"
	default:
		return ""
	}
}
