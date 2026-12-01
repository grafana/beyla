// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
)

// The kernel counts data symbols too when it decides whether a name is ambiguous.
type symbolInfo struct {
	count    int
	function bool
}

// The empty module in /proc/kallsyms denotes vmlinux.
type kallsyms map[string]map[string]symbolInfo

func readSymbols(path string, wanted map[string]bool) (kallsyms, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	result := kallsyms{}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		_, rest := cutField(lines.Bytes())
		kind, rest := cutField(rest)
		name, owner := cutField(rest)

		if len(kind) != 1 || !wanted[string(name)] {
			continue
		}

		sym := string(name)
		if result[sym] == nil {
			result[sym] = map[string]symbolInfo{}
		}

		module := string(bytes.Trim(owner, "[] \t"))
		info := result[sym][module]
		info.count++
		// kallsyms marks text with t/T and weak functions with w/W.
		info.function = info.function || bytes.ContainsAny(kind, "tTwW")
		result[sym][module] = info
	}

	return result, lines.Err()
}

// Avoid allocating a slice of fields for every line in /proc/kallsyms.
func cutField(line []byte) (field, rest []byte) {
	line = bytes.TrimLeft(line, " \t")
	if end := bytes.IndexAny(line, " \t"); end >= 0 {
		return line[:end], line[end+1:]
	}

	return line, nil
}

func (symbols kallsyms) resolvePMUSymbol(symbol string) string {
	names := [2]string{symbol, syscallPrefix() + symbol}
	// The named PMU API may have retried with the architecture prefix.
	for _, name := range names {
		if symbols.ambiguousFunction(name) {
			return name
		}
	}

	// The duplicate may have disappeared since the failed attachment.
	for _, name := range names {
		for _, info := range symbols[name] {
			if info.function {
				return name
			}
		}
	}

	return symbol
}

func (symbols kallsyms) ambiguousFunction(name string) bool {
	count := 0
	hasFunction := false
	for _, info := range symbols[name] {
		count += info.count
		hasFunction = hasFunction || info.function
		if count > 1 && hasFunction {
			return true
		}
	}
	return false
}

// An empty list means the original name is ambiguous and the scan must try again.
func (symbols kallsyms) targets(symbol, patchDir string) ([]string, error) {
	owners := symbols[symbol]
	base := owners[""]
	if base.count != 1 || !base.function {
		return nil, fmt.Errorf("cannot identify a single vmlinux function for %q", symbol)
	}
	if len(owners) == 1 {
		return []string{symbol}, nil
	}

	modules, err := activeLivepatches(patchDir, symbol)
	if err != nil {
		return nil, err
	}

	// Sysfs names the original function. Use a qualified name only if the patch defines that symbol.
	targets := make([]string, 0, len(modules))
	for _, module := range modules {
		replacement := owners[module]
		if replacement.count != 1 || !replacement.function {
			return nil, fmt.Errorf("cannot identify function %q in livepatch %s", symbol, module)
		}

		targets = append(targets, module+":"+symbol)
	}

	return targets, nil
}
