// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience // import "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"

import (
	"errors"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

var (
	programType      = reflect.TypeFor[*ebpf.Program]()
	programGetNextID = ebpf.ProgramGetNextID
)

// The IDs of the programs that LoadSpec loads, so that OBI can tell its own programs
// from those of other tools, even when they run in the same process. The set is shared
// by every OBI instance in the process, such as two Collector receivers.
var (
	loadedMu       sync.Mutex
	loadedPrograms = map[ebpf.ProgramID]struct{}{}
	// Set when listing program IDs fails with EPERM, without CAP_SYS_ADMIN or under an LSM
	// or seccomp policy, so the set can't be pruned.
	recordingDisabled bool
)

func LoadedProgramIDs() []ebpf.ProgramID {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	return slices.Sorted(maps.Keys(loadedPrograms))
}

// ForgetLoadedProgram removes a program the kernel no longer has. The kernel allocates
// program IDs cyclically, so a removed ID is not reused until the counter wraps.
func ForgetLoadedProgram(id ebpf.ProgramID) {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	delete(loadedPrograms, id)
}

// recordLoadedPrograms records the programs that LoadAndAssign assigned to objects. It also
// forgets the recorded programs the kernel no longer has, so the set stays bounded when the
// internal BPF metrics, the only other caller of ForgetLoadedProgram, are off.
func recordLoadedPrograms(objects any) {
	programs := assignedPrograms(objects)
	ids := make([]ebpf.ProgramID, 0, len(programs))
	for name, program := range programs {
		id, err := programID(program)
		if err != nil {
			slog.Warn("can't record a loaded BPF program", "program", name, "error", err)
			continue
		}
		ids = append(ids, id)
	}

	loadedMu.Lock()
	defer loadedMu.Unlock()

	if recordingDisabled {
		return
	}

	if err := forgetRemovedPrograms(); err != nil {
		slog.Debug("not recording loaded BPF programs: the kernel refused to list program IDs", "error", err)
		clear(loadedPrograms)
		recordingDisabled = true
		return
	}

	for _, id := range ids {
		loadedPrograms[id] = struct{}{}
	}
}

func forgetRemovedPrograms() error {
	for id := range loadedPrograms {
		exists, err := programExists(id)
		if errors.Is(err, unix.EPERM) {
			return err
		}

		if err == nil && !exists {
			delete(loadedPrograms, id)
		}
	}

	return nil
}

func programExists(id ebpf.ProgramID) (bool, error) {
	nextID, err := programGetNextID(id - 1)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return nextID == id, nil
}

func programID(program *ebpf.Program) (ebpf.ProgramID, error) {
	info, err := program.Info()
	if err != nil {
		return 0, err
	}

	id, ok := info.ID()
	if !ok {
		return 0, errors.New("the kernel does not report program IDs")
	}

	return id, nil
}

func assignedPrograms(objects any) map[string]*ebpf.Program {
	programs := map[string]*ebpf.Program{}

	value := reflect.Indirect(reflect.ValueOf(objects))
	if value.Kind() == reflect.Struct {
		collectPrograms(value, programs)
	}

	return programs
}

func collectPrograms(value reflect.Value, programs map[string]*ebpf.Program) {
	for i := range value.NumField() {
		field := value.Type().Field(i)
		fieldValue := value.Field(i)

		// bpf2go groups the tagged fields into embedded structs that carry no tag.
		name := field.Tag.Get("ebpf")
		switch {
		case name == "" && field.Type.Kind() == reflect.Struct:
			collectPrograms(fieldValue, programs)
		case name != "" && field.Type == programType && !fieldValue.IsNil():
			programs[name] = fieldValue.Interface().(*ebpf.Program)
		}
	}
}
