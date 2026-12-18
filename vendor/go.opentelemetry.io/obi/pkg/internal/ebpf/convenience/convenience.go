// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience // import "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

const PinInternal = ebpf.PinType(100)

func roundToNearestMultiple(x, n uint32) uint32 {
	if x < n {
		return n
	}

	if x%n == 0 {
		return x
	}

	return (x + n/2) / n * n
}

// RingBuf and UserRingbuf max_entries must be page-aligned: both go through the kernel's ringbuf_map_alloc
func alignMaxEntriesIfRingBuf(m *ebpf.MapSpec) {
	if m.Type == ebpf.RingBuf || m.Type == ebpf.UserRingbuf {
		m.MaxEntries = roundToNearestMultiple(m.MaxEntries, uint32(os.Getpagesize()))
	}
}

// ResolveMaps sets up internal maps and ensures sane max entries values
func ResolveMaps(spec *ebpf.CollectionSpec, sharedMaps map[string]*ebpf.Map, mu *sync.Mutex) (*ebpf.CollectionOptions, error) {
	collOpts := ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{}}

	mu.Lock()
	defer mu.Unlock()

	for k, v := range spec.Maps {
		alignMaxEntriesIfRingBuf(v)

		if v.Pinning != PinInternal {
			continue
		}

		v.Pinning = ebpf.PinNone
		internalMap := sharedMaps[k]

		var err error

		if internalMap == nil {
			internalMap, err = ebpf.NewMap(v)
			if err != nil {
				return nil, fmt.Errorf("failed to load shared map: %w", err)
			}

			sharedMaps[k] = internalMap
			runtime.SetFinalizer(internalMap, (*ebpf.Map).Close)
		}

		collOpts.MapReplacements[k] = internalMap
	}

	return &collOpts, nil
}

// LoadSpec loads a BPF collection spec into the provided objects, handling
// constant rewriting, PinInternal map resolution, and bpffs pin path setup.
// Notes about some parameters:
// - constants: optional map of BPF constants to rewrite (may be nil)
// - sharedMaps: map store for PinInternal maps, shared across specs within the same agent
// - pinPath: bpffs pin path for PinByName maps (empty string to skip)
// - cache: optional kernel BTF cache shared across loads (may be nil)
//
// LoadSpec records the IDs of the programs it loads (see LoadedProgramIDs): the internal
// BPF metrics report only programs loaded through it.
func LoadSpec(spec *ebpf.CollectionSpec, objects any, constants map[string]any, sharedMaps map[string]*ebpf.Map, mu *sync.Mutex, pinPath string, cache *btf.Cache) error {
	if constants != nil {
		if err := RewriteConstants(spec, constants); err != nil {
			return fmt.Errorf("rewriting BPF constants: %w", err)
		}
	}

	collOpts, err := ResolveMaps(spec, sharedMaps, mu)
	if err != nil {
		return fmt.Errorf("resolving maps: %w", err)
	}

	collOpts.Programs = ebpf.ProgramOptions{LogSizeStart: 640 * 1024}
	collOpts.Maps = ebpf.MapOptions{PinPath: pinPath}
	collOpts.Cache = cache

	if err := spec.LoadAndAssign(objects, collOpts); err != nil {
		return fmt.Errorf("loading and assigning BPF objects: %w", err)
	}

	recordLoadedPrograms(objects)

	return nil
}

const (
	MaxMapEntries       uint32 = 1 << 24
	MinMapEntries       uint32 = 64
	MinResizableMapSize uint32 = 64
)

// isResizableMapType returns true for map types where scaling MaxEntries
// is meaningful. Excludes special map types whose MaxEntries has fixed
// semantics (e.g. ProgramArray entries are tail-call slots, not data), and
// array types, whose MaxEntries is a valid index space rather than a capacity
// (e.g. valid_pids is indexed using a constant shared with userspace).
func isResizableMapType(t ebpf.MapType) bool {
	switch t {
	case ebpf.Array, ebpf.PerCPUArray,
		ebpf.ProgramArray, ebpf.PerfEventArray, ebpf.CGroupArray,
		ebpf.ArrayOfMaps, ebpf.HashOfMaps,
		ebpf.DevMap, ebpf.SockMap, ebpf.CPUMap, ebpf.XSKMap, ebpf.SockHash,
		ebpf.DevMapHash, ebpf.ReusePortSockArray:
		return false
	default:
		return true
	}
}

// SetupMapSizes scales all resizable maps in the spec by globalScaleFactor.
// If globalScaleFactor > 0, sizes are doubled that many times (left shift).
// If globalScaleFactor < 0, sizes are halved that many times (right shift).
// Maps with PinByName are skipped regardless of scale factor.
func SetupMapSizes(spec *ebpf.CollectionSpec, globalScaleFactor int) {
	if globalScaleFactor == 0 {
		return
	}

	for _, mSpec := range spec.Maps {
		mSpec.MaxEntries = ScaledMaxEntries(mSpec, globalScaleFactor)
	}
}

func ScaledMaxEntries(mSpec *ebpf.MapSpec, globalScaleFactor int) uint32 {
	oldEntries := mSpec.MaxEntries

	if globalScaleFactor == 0 ||
		!isResizableMapType(mSpec.Type) ||
		oldEntries < MinResizableMapSize ||
		mSpec.Pinning == ebpf.PinByName {
		return oldEntries
	}

	var newEntries uint32

	if globalScaleFactor > 0 {
		newEntries = oldEntries << uint32(globalScaleFactor)
		if newEntries < oldEntries {
			newEntries = MaxMapEntries
		}
	} else {
		newEntries = oldEntries >> uint32(-globalScaleFactor)
	}

	if newEntries < MinMapEntries && oldEntries >= MinMapEntries {
		newEntries = MinMapEntries
	}
	if newEntries > MaxMapEntries {
		newEntries = MaxMapEntries
	}

	return newEntries
}

// MissingConstantsError is returned by [RewriteConstants].
type MissingConstantsError struct {
	// The constants missing from .rodata.
	Constants []string
}

func (m *MissingConstantsError) Error() string {
	return "some constants are missing from .rodata: " + strings.Join(m.Constants, ", ")
}

// RewriteConstants replaces the value of multiple constants through the
// CollectionSpec.Variables API, in place of the CollectionSpec.RewriteConstants
// method that cilium/ebpf removed.
//
// The constant must be defined like so in the C program:
//
//	volatile const type foobar;
//	volatile const type foobar = default;
//
// Replacement values must be of the same length as the C sizeof(type).
// If necessary, they are marshaled according to the same rules as
// map values.
//
// From Linux 5.5 the verifier will use constants to eliminate dead code.
//
// Returns an error wrapping [MissingConstantsError] if a constant doesn't exist.
func RewriteConstants(cs *ebpf.CollectionSpec, consts map[string]any) error {
	var missing []string
	for n, c := range consts {
		v, ok := cs.Variables[n]
		if !ok {
			missing = append(missing, n)
			continue
		}

		if !v.Constant() {
			return fmt.Errorf("variable %s is not a constant", n)
		}

		if err := v.Set(c); err != nil {
			return fmt.Errorf("rewriting constant %s: %w", n, err)
		}
	}

	if len(missing) != 0 {
		return fmt.Errorf("rewrite constants: %w", &MissingConstantsError{Constants: missing})
	}

	return nil
}
