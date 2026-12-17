// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// database.go builds and maintains the JSON offset database used by make update-offsets.
// It retains compiler identities and independent library measurements, and writes database
// updates atomically.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"bytes"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

func Inspect(path string) (Measurement, error) {
	f, err := elf.Open(path)
	if err != nil {
		return Measurement{}, err
	}

	defer f.Close()

	build, err := ReadCompiler(f)
	if err != nil {
		return Measurement{}, err
	}

	if build.Rustc == "" {
		return Measurement{}, fmt.Errorf("rust compiler version missing in %s", path)
	}

	crates, err := ReadCrates(f)
	if err != nil {
		return Measurement{}, err
	}

	for _, library := range rustTrackedCrates {
		if err := crates.SourceErrors[library]; err != nil {
			return Measurement{}, err
		}
	}

	result := Measurement{Compiler: Profile{Arch: build.Arch, Rustc: build.Rustc, CompilerCommit: build.CompilerCommit}}
	specs := measurementTypes(crates.Versions)

	if len(specs) == 0 {
		return result, nil
	}

	reader, err := newLayoutReader(f)
	if err != nil {
		return Measurement{}, err
	}

	for _, spec := range specs {
		if len(reader.entries(spec)) == 0 {
			return Measurement{}, fmt.Errorf("rust DWARF type %s is missing", spec.name)
		}

		versions := crates.Versions[spec.library]

		// DWARF type names do not identify which crate version defines a layout.
		if len(versions) > 1 {
			return Measurement{}, fmt.Errorf("cannot measure %s: multiple linked versions %v", spec.library, versions)
		}

		record, err := reader.measure(spec)
		if err != nil {
			return Measurement{}, err
		}

		record.Version = versions[0]
		result.Types = append(result.Types, record)
	}

	return result, nil
}

func measurementTypes(crates map[string][]string) []typeMeasurement {
	var specs []typeMeasurement
	if len(crates["rustls"]) > 0 {
		specs = append(specs, rustlsTypes(crates["rustls"])...)
	}

	if len(crates["hyper"]) > 0 {
		specs = append(specs, hyperTypes...)
	}

	if len(crates["tokio"]) > 0 {
		specs = append(specs, tokioQueueTypes...)
	}

	return specs
}

func Load(path string) (Database, error) {
	var database Database
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return database, nil
	}

	if err != nil {
		return database, err
	}

	if err := json.Unmarshal(data, &database); err != nil {
		return database, err
	}
	return database, database.validateReferences()
}

// HasLibraryOffsets checks for a recorded measurement
func (d Database) HasLibraryOffsets(arch, library, version, variant string) bool {
	for _, entry := range d.Libraries {
		if entry.Library != library || entry.Variant != variant || !slices.Contains(entry.Versions, version) {
			continue
		}
		for _, build := range entry.Builds {
			if d.Profiles[build].Arch == arch {
				return true
			}
		}
	}
	return false
}

func compilerCommitsMatch(first, second string) bool {
	return first == "" || second == "" || first == second
}

func (p Profile) sameBuild(other Profile) bool {
	return p.Arch == other.Arch && p.Rustc == other.Rustc && compilerCommitsMatch(p.CompilerCommit, other.CompilerCommit)
}

func (d *Database) Add(measured Measurement) error {
	next := *d
	next.Profiles = slices.Clone(d.Profiles)
	next.Types = slices.Clone(d.Types)
	next.Libraries = slices.Clone(d.Libraries)

	var builds []int
	for i, existing := range next.Profiles {
		if existing.sameBuild(measured.Compiler) {
			if existing.CompilerCommit == "" {
				next.Profiles[i].CompilerCommit = measured.Compiler.CompilerCommit
			}

			builds = append(builds, i)
		}
	}

	if len(builds) == 0 {
		builds = append(builds, len(next.Profiles))
		next.Profiles = append(next.Profiles, measured.Compiler)
	}

	type libraryVersion struct{ library, version string }
	groups := map[libraryVersion][]int{}
	for _, record := range measured.Types {
		layout := TypeLayout{Type: record.Type, Fields: record.Fields}
		index := slices.IndexFunc(next.Types, func(existing TypeLayout) bool {
			return existing.Type == layout.Type && maps.Equal(existing.Fields, layout.Fields)
		})

		if index < 0 {
			index = len(next.Types)
			layout.Fields = maps.Clone(layout.Fields)
			next.Types = append(next.Types, layout)
		}

		key := libraryVersion{record.Library, record.Version}
		groups[key] = append(groups[key], index)
	}

	for key, types := range groups {
		slices.Sort(types)
		entry := LibraryOffsets{Library: key.library, Versions: []string{key.version}, Variant: measured.Variant, Builds: builds, Types: types}
		if err := next.addLibrary(entry, measured.Compiler); err != nil {
			return err
		}
	}

	if err := next.compact(); err != nil {
		return err
	}

	*d = next
	return nil
}

// Replace adds measured in place of the layouts it would conflict with: those recorded for
// its library versions and variant on its architecture, by any compiler. Compiler profiles
// are kept, because they identify executables that record only a compiler commit.
func (d *Database) Replace(measured Measurement) error {
	next := *d
	for _, record := range measured.Types {
		next.Libraries = next.withoutArch(record.Library, record.Version, measured.Variant, measured.Compiler.Arch)
	}

	if err := next.Add(measured); err != nil {
		return err
	}

	*d = next
	return nil
}

// withoutArch splits the measured version out of shared records, so other versions keep their builds.
func (d Database) withoutArch(library, version, variant, arch string) []LibraryOffsets {
	var libraries []LibraryOffsets
	for _, entry := range d.Libraries {
		if entry.Library != library || entry.Variant != variant || !slices.Contains(entry.Versions, version) {
			libraries = append(libraries, entry)
			continue
		}

		others := entry
		others.Versions = slices.DeleteFunc(slices.Clone(entry.Versions), func(v string) bool { return v == version })

		measured := entry
		measured.Versions = []string{version}
		measured.Builds = slices.DeleteFunc(slices.Clone(entry.Builds), func(index int) bool { return d.Profiles[index].Arch == arch })

		libraries = append(libraries, others, measured)
	}

	return libraries
}

func (d *Database) addLibrary(entry LibraryOffsets, compiler Profile) error {
	version := entry.Versions[0]
	matching := -1
	for i, existing := range d.Libraries {
		if existing.Library != entry.Library || existing.Variant != entry.Variant || !slices.Contains(existing.Versions, version) {
			continue
		}

		if slices.Equal(existing.Types, entry.Types) {
			matching = i
			continue
		}

		for _, build := range existing.Builds {
			if d.Profiles[build].Arch == compiler.Arch {
				return fmt.Errorf("conflicting offsets for %s %s variant %q on %s", entry.Library, version, entry.Variant, compiler.Arch)
			}
		}
	}

	if matching >= 0 {
		existing := d.Libraries[matching]
		entry.Builds = append(slices.Clone(existing.Builds), entry.Builds...)
		slices.Sort(entry.Builds)
		entry.Builds = slices.Compact(entry.Builds)
		if slices.Equal(entry.Builds, existing.Builds) {
			return nil
		}

		// Extend only the measured version; the others have not been built with this compiler.
		d.Libraries[matching].Versions = slices.DeleteFunc(slices.Clone(existing.Versions), func(v string) bool { return v == version })
	}

	d.Libraries = append(d.Libraries, entry)

	return nil
}

// reorder sorts shared records and returns the old-to-new index mapping.
func reorder[T any](values []T) ([]T, map[int]int) {
	order := make([]int, len(values))
	keys := make([][]byte, len(values))
	for i := range order {
		order[i] = i
		keys[i], _ = json.Marshal(values[i])
	}

	slices.SortFunc(order, func(i, j int) int { return bytes.Compare(keys[i], keys[j]) })
	result := make([]T, len(values))
	indices := make(map[int]int, len(values))
	for next, old := range order {
		result[next], indices[old] = values[old], next
	}

	return result, indices
}

func (d *Database) compact() error {
	if err := d.validateReferences(); err != nil {
		return err
	}

	profiles, buildIDs := reorder(d.Profiles)
	// Drop layouts that lost their last library reference during pruning.
	used := map[int]bool{}
	for _, entry := range d.Libraries {
		if len(entry.Versions) > 0 && len(entry.Builds) > 0 {
			for _, index := range entry.Types {
				used[index] = true
			}
		}
	}

	var layouts []TypeLayout
	oldIDs := map[int]int{}
	for index, layout := range d.Types {
		if used[index] {
			oldIDs[index] = len(layouts)
			layouts = append(layouts, layout)
		}
	}

	layouts, sortedIDs := reorder(layouts)
	var entries []LibraryOffsets
	groups := map[string]int{}
	for _, entry := range d.Libraries {
		if len(entry.Versions) == 0 || len(entry.Builds) == 0 {
			continue
		}

		entry.Builds = slices.Clone(entry.Builds)
		entry.Types = slices.Clone(entry.Types)
		for i, old := range entry.Builds {
			entry.Builds[i] = buildIDs[old]
		}

		for i, old := range entry.Types {
			entry.Types[i] = sortedIDs[oldIDs[old]]
		}

		slices.Sort(entry.Builds)
		slices.Sort(entry.Types)
		versions := entry.Versions
		entry.Versions = nil
		encoded, _ := json.Marshal(entry)
		key := string(encoded)

		index, found := groups[key]
		if !found {
			index = len(entries)
			groups[key] = index
			entries = append(entries, entry)
		}

		entries[index].Versions = append(entries[index].Versions, versions...)
	}

	for i := range entries {
		slices.Sort(entries[i].Versions)
		entries[i].Versions = slices.Compact(entries[i].Versions)
	}

	entries, _ = reorder(entries)
	d.Profiles, d.Types, d.Libraries = profiles, layouts, entries

	return nil
}

func (d Database) validateReferences() error {
	for _, entry := range d.Libraries {
		for _, index := range entry.Builds {
			if index < 0 || index >= len(d.Profiles) {
				return fmt.Errorf("invalid Rust compiler index %d", index)
			}
		}

		for _, index := range entry.Types {
			if index < 0 || index >= len(d.Types) {
				return fmt.Errorf("invalid Rust type layout index %d", index)
			}
		}
	}

	return nil
}

func (d *Database) Write(path string) error {
	if err := d.compact(); err != nil {
		return err
	}

	return WriteJSON(path, d)
}

// WriteJSON writes value as indented JSON without HTML escaping and replaces path atomically.
func WriteJSON(path string, value any) error {
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(value); err != nil {
		return err
	}

	return WriteFile(path, data.Bytes(), 0o644)
}

// WriteFile replaces path by rename, so a reader never sees a partially written file.
func WriteFile(path string, data []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	temporary, err := os.CreateTemp(filepath.Dir(path), ".rust-offsets-*")
	if err != nil {
		return err
	}

	defer os.Remove(temporary.Name())

	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}

	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}

	if err := temporary.Close(); err != nil {
		return err
	}

	return os.Rename(temporary.Name(), path)
}
