// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// dwarf.go measures fixed library types in DWARF-enabled build fixtures.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"debug/dwarf"
	"debug/elf"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.opentelemetry.io/obi/internal/dwarfutil"
)

const maxRustFieldOffset = 1 << 20

// The layout reader uses the qualified type names to find every linked definition.
// Nested fields follow the type references within each definition.
type layoutReader struct {
	data             *dwarf.Data
	typeEntryOffsets map[string][]dwarf.Offset
}

// newLayoutReader indexes the fixture's struct definitions by namespace and name in one DWARF scan.
func newLayoutReader(f *elf.File) (*layoutReader, error) {
	d, err := f.DWARF()
	if err != nil {
		return nil, err
	}

	index := &layoutReader{
		data:             d,
		typeEntryOffsets: map[string][]dwarf.Offset{},
	}
	reader := d.Reader()
	var scopes []string
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			return index, err
		}

		if entry.Tag == 0 {
			if len(scopes) > 0 {
				scopes = scopes[:len(scopes)-1]
			}
			continue
		}

		name, _ := entry.Val(dwarf.AttrName).(string)
		if entry.Tag == dwarf.TagStructType && entry.Val(dwarf.AttrDeclaration) != true {
			var parts []string

			for _, scope := range scopes {
				if scope != "" {
					parts = append(parts, scope)
				}
			}

			parts = append(parts, name)
			qualifiedName := strings.Join(parts, "::")
			index.typeEntryOffsets[qualifiedName] = append(index.typeEntryOffsets[qualifiedName], entry.Offset)
		}

		if entry.Children {
			scope := ""
			if entry.Tag == dwarf.TagNamespace {
				scope = name
			}
			scopes = append(scopes, scope)
		}
	}
}

// rustDwarfField returns a nested struct field's type and byte offset, rejecting offsets above the Rust limit.
func rustDwarfField(t dwarf.Type, path ...string) (uint32, dwarf.Type, error) {
	offset, leaf, err := dwarfutil.FieldPath(t, path...)
	if err != nil {
		return 0, nil, err
	}
	if offset > maxRustFieldOffset {
		return 0, nil, fmt.Errorf("rust field %s offset %d exceeds %d", strings.Join(path, "."), offset, maxRustFieldOffset)
	}
	return uint32(offset), leaf, nil
}

type measuredField struct {
	paths []string
	size  int64
}

type typeMeasurement struct {
	library, name string
	aliases       []string
	baseField     string // If present in the type, this field must start at offset zero.
	fields        map[string]measuredField
}

// The pointer and usize fields are eight bytes on both supported architectures.
const rustWordSize = 8

// Aliases account for namespace moves and fixed-shape generic library handles.
// A wildcard measures every matching instantiation and requires their offsets to agree.
func (r *layoutReader) entries(spec typeMeasurement) []dwarf.Offset {
	for _, name := range append([]string{spec.name}, spec.aliases...) {
		if prefix, suffix, wildcard := strings.Cut(name, "*"); wildcard {
			var offsets []dwarf.Offset
			for actual, entries := range r.typeEntryOffsets {
				if strings.HasPrefix(actual, prefix) && strings.HasSuffix(actual, suffix) {
					offsets = append(offsets, entries...)
				}
			}

			if len(offsets) > 0 {
				slices.Sort(offsets)
				return offsets
			}
		}

		if entries := r.typeEntryOffsets[name]; len(entries) > 0 {
			return entries
		}
	}

	return nil
}

func (r *layoutReader) measure(spec typeMeasurement) (TypeOffsets, error) {
	var first TypeOffsets
	for i, entry := range r.entries(spec) {
		t, err := r.data.Type(entry)
		if err != nil {
			return first, err
		}

		if t.Size() <= 0 || t.Size() > maxRustFieldOffset {
			return first, fmt.Errorf("invalid size for %s", spec.name)
		}

		if spec.baseField != "" {
			offset, _, err := rustDwarfField(t, spec.baseField)
			if err != nil && !errors.Is(err, dwarfutil.ErrFieldNotFound) {
				return first, err
			}

			if offset != 0 {
				return first, fmt.Errorf("%s.%s is not at the type base", spec.name, spec.baseField)
			}
		}

		measured := TypeOffsets{Library: spec.library, Type: spec.name, Fields: map[string]uint32{}}
		for field, spec := range spec.fields {
			var offset uint32
			var leaf dwarf.Type
			for _, path := range spec.paths {
				offset, leaf, err = rustDwarfField(t, strings.Split(path, ".")...)
				if errors.Is(err, dwarfutil.ErrFieldNotFound) {
					continue
				}

				break
			}

			if err != nil {
				return first, fmt.Errorf("%s %s: %w", measured.Type, field, err)
			}

			if spec.size != 0 && leaf.Size() != spec.size {
				return first, fmt.Errorf("%s.%s has size %d, expected %d", measured.Type, field, leaf.Size(), spec.size)
			}

			if leaf.Size() < 0 || int64(offset)+leaf.Size() > t.Size() {
				return first, fmt.Errorf("%s.%s exceeds its containing type", measured.Type, field)
			}

			measured.Fields[field] = offset
		}

		if i > 0 && !maps.Equal(first.Fields, measured.Fields) {
			return first, fmt.Errorf("conflicting offsets for %s", spec.name)
		}

		first = measured
	}

	if first.Type == "" {
		return first, fmt.Errorf("rust DWARF type %s is missing", spec.name)
	}

	return first, nil
}
