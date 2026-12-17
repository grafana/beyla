// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import "debug/elf"

// uprobeBlockingSections hold the reference hash of executables that hash their own loaded machine
// code at startup and exit when it differs, as it does once a uprobe breakpoint is written to it.
var uprobeBlockingSections = []string{
	".clickhouse.hash",      // ClickHouse since 22.6
	".note.ClickHouse.hash", // ClickHouse 21.1 to 22.5
}

// ShouldSkipUprobes reports whether a uprobe anywhere in the executable would make it refuse to start.
// Only ClickHouse is known to do this today; the check is kept generic so other executables can be
// added to uprobeBlockingSections.
func ShouldSkipUprobes(f *elf.File) bool {
	for _, name := range uprobeBlockingSections {
		if f.Section(name) != nil {
			return true
		}
	}
	return false
}

type Sym struct {
	Name string
	Off  uint64
	// Value is the raw ELF virtual address; Off may be a translated file offset.
	Value uint64
	Len   uint64
	Prog  *elf.Prog
}
