// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/hashicorp/go-version"
	"github.com/prometheus/procfs"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

func ilog() *slog.Logger {
	return slog.With("component", "ebpf.Instrumenter")
}

var (
	errUSDTProbeNotFound = errors.New("USDT probe not found")

	findNamespacedPids = procs.FindNamespacedPids
	attachKprobe       = func(symbol string, program *ebpf.Program) (io.Closer, error) {
		return kprobe.Attach(symbol, program, false)
	}
	attachKretprobe = func(symbol string, program *ebpf.Program) (io.Closer, error) {
		return kprobe.Attach(symbol, program, true)
	}
)

func closeAll(closers []io.Closer) {
	for i := range closers {
		closers[i].Close()
	}
}

func closeAllReverse(closers []io.Closer) {
	for _, closer := range slices.Backward(closers) {
		closer.Close()
	}
}

type reverseCloser struct {
	closers []io.Closer
	once    sync.Once
	err     error
}

// goProbeGroupTracer provides ordered optional Go probes that must be attached
// atomically after the tracer's baseline Go probes.
type goProbeGroupTracer interface {
	GoProbeGroups() []ebpfcommon.GoProbeGroup
}

// processScopedGoProbeTracer registers optional Go probes that are attached
// for individual processes after their executable-scoped probe group succeeds.
type processScopedGoProbeTracer interface {
	RegisterProcessScopedGoProbe(uint64, uint64, ebpfcommon.GoProbe)
	UnregisterProcessScopedGoProbes(uint64, uint64)
}

type processScopedGoProbeRegistration struct {
	tracer processScopedGoProbeTracer
	probe  ebpfcommon.GoProbe
}

type resolvedGoProbeGroup struct {
	copyID string
	group  ebpfcommon.GoProbeGroup
}

type goProbeGroupSymbol struct {
	copyID string
	symbol string
}

func (c *reverseCloser) Close() error {
	c.once.Do(func() {
		for _, v := range slices.Backward(c.closers) {
			c.err = errors.Join(c.err, v.Close())
		}
	})

	return c.err
}

type usdtIPMapDeleter interface {
	Delete(key any) error
}

type usdtIPMapCleanup struct {
	ipMap usdtIPMapDeleter
	keys  []obiUSDTIPKey
}

func (c usdtIPMapCleanup) Close() error {
	if c.ipMap == nil {
		return nil
	}

	var cleanupErr error
	for _, key := range c.keys {
		if err := c.ipMap.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}

	return cleanupErr
}

type usdtLinkCloser struct {
	link    io.Closer
	cleanup usdtIPMapCleanup
	once    sync.Once
	err     error
}

func (c *usdtLinkCloser) Close() error {
	c.once.Do(func() {
		var closeErr error
		if c.link != nil {
			closeErr = c.link.Close()
		}

		c.err = errors.Join(closeErr, c.cleanup.Close())
	})

	return c.err
}

func (i *instrumenter) goprobes(exe *link.Executable, exePath string, p Tracer) error {
	goProbes := p.GoProbes()

	i.gatherGoOffsets(goProbes)

	closers, attachedSymbols, err := i.instrumentProbesWithResults(exe, exePath, goProbes)
	if err != nil {
		return err
	}
	if noGoProbeAttached(attachedSymbols) {
		ilog().Warn("no Go probes attached to executable, it will produce no telemetry",
			"process", i.processName, "wanted_symbols", len(attachedSymbols))
	}
	i.closables = append(i.closables, closers...)

	if groupedTracer, ok := p.(goProbeGroupTracer); ok {
		attachedGroupSymbols := map[goProbeGroupSymbol]struct{}{}
		for _, group := range groupedTracer.GoProbeGroups() {
			if !goProbeGroupPrerequisitesAttached(group, attachedSymbols) {
				continue
			}
			processScopedTracer, hasProcessScopedTracer := p.(processScopedGoProbeTracer)
			if goProbeGroupHasProcessScopedProbe(group) && !hasProcessScopedTracer {
				continue
			}
			for _, resolvedGroup := range i.gatherGoProbeGroupOffsets(group) {
				if goProbeGroupConflictsWithAttached(resolvedGroup, attachedGroupSymbols) {
					continue
				}
				groupClosers := i.instrumentOptionalGoProbeGroup(exe, exePath, resolvedGroup.group)
				// a group of process-scoped probes only attaches nothing here
				if len(groupClosers) == 0 && !goProbeGroupOnlyProcessScoped(resolvedGroup.group) {
					continue
				}
				recordGoProbeGroupSymbols(resolvedGroup, attachedGroupSymbols)
				if len(groupClosers) > 0 {
					i.closables = append(i.closables, &reverseCloser{closers: groupClosers})
				}
				if hasProcessScopedTracer {
					for _, candidate := range resolvedGroup.group.Probes {
						if candidate.ProcessScoped {
							i.processScopedGoProbes = append(
								i.processScopedGoProbes,
								processScopedGoProbeRegistration{
									tracer: processScopedTracer,
									probe:  candidate,
								},
							)
						}
					}
				}
			}
		}
	}

	return nil
}

func (i *instrumenter) registerProcessScopedGoProbes(key ExecutableKey) {
	for _, registration := range i.processScopedGoProbes {
		registration.tracer.RegisterProcessScopedGoProbe(
			key.Dev,
			key.Ino,
			registration.probe,
		)
	}
}

func noGoProbeAttached(attachedSymbols map[string]bool) bool {
	if len(attachedSymbols) == 0 {
		return false
	}
	for _, attached := range attachedSymbols {
		if attached {
			return false
		}
	}
	return true
}

func (i *instrumenter) instrumentProbes(
	exe *link.Executable,
	exePath string,
	probes map[string][]*ebpfcommon.ProbeDesc,
) ([]io.Closer, error) {
	closers, _, err := i.instrumentProbesWithResults(exe, exePath, probes)
	return closers, err
}

func (i *instrumenter) instrumentProbesWithResults(
	exe *link.Executable,
	exePath string,
	probes map[string][]*ebpfcommon.ProbeDesc,
) ([]io.Closer, map[string]bool, error) {
	log := ilog().With("probes", "instrumentProbes")

	var closers []io.Closer
	attachedSymbols := make(map[string]bool, len(probes))

	for symbolName, probeArray := range probes {
		symbolAttached := len(probeArray) > 0
		for _, probe := range probeArray {
			log.Debug("going to instrument function", "function", symbolName, "programs", probe)

			if probe.Skip {
				symbolAttached = false
				if probe.Required {
					closeAll(closers)
					return nil, nil, fmt.Errorf("required symbol %q was not resolved", symbolName)
				}
				log.Debug("skipping unresolved optional uprobe", "function", symbolName)
				continue
			}

			cls, err := i.uprobe(exe, exePath, probe)

			switch {
			case err != nil:
				symbolAttached = false
				closeAll(cls)

				if probe.Required {
					closeAll(closers)
					if i.metrics != nil {
						i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingUprobe)
					}
					return nil, nil, fmt.Errorf("instrumenting function %q: %w", symbolName, err)
				}

				// error will be common here since this could be no openssl loaded
				log.Debug("error instrumenting uprobe", "function", symbolName, "error", err)
			case len(cls) == 0:
				symbolAttached = false
				if probe.Required {
					closeAll(closers)
					return nil, nil, fmt.Errorf("required symbol %q did not attach a probe", symbolName)
				}
				log.Debug("no uprobe links attached", "function", symbolName)
			default:
				closers = append(closers, cls...)
			}
		}
		attachedSymbols[symbolName] = symbolAttached
	}

	return closers, attachedSymbols, nil
}

type goProbeAttacher func(string, *ebpfcommon.ProbeDesc) ([]io.Closer, error)

func goProbeGroupHasProcessScopedProbe(group ebpfcommon.GoProbeGroup) bool {
	for _, candidate := range group.Probes {
		if candidate.ProcessScoped {
			return true
		}
	}
	return false
}

func goProbeGroupOnlyProcessScoped(group ebpfcommon.GoProbeGroup) bool {
	for _, candidate := range group.Probes {
		if !candidate.ProcessScoped {
			return false
		}
	}
	return len(group.Probes) > 0
}

func goProbeGroupPrerequisitesAttached(
	group ebpfcommon.GoProbeGroup,
	attachedSymbols map[string]bool,
) bool {
	log := ilog().With("probes", "instrumentOptionalGoProbeGroup", "group", group.Name)
	for _, symbol := range group.RequiresAll {
		if !attachedSymbols[symbol] {
			log.Debug("skipping optional uprobe group because a required symbol was not attached",
				"function", symbol)
			return false
		}
	}
	if len(group.RequiresAny) == 0 {
		return true
	}
	for _, symbol := range group.RequiresAny {
		if attachedSymbols[symbol] {
			return true
		}
	}
	log.Debug("skipping optional uprobe group because no alternative required symbol was attached",
		"functions", group.RequiresAny)

	return false
}

func goProbeGroupConflictsWithAttached(
	group resolvedGoProbeGroup,
	attachedSymbols map[goProbeGroupSymbol]struct{},
) bool {
	log := ilog().With(
		"probes", "instrumentOptionalGoProbeGroup",
		"group", group.group.Name,
		"copy_id", group.copyID,
	)
	for _, symbol := range group.group.ConflictsAny {
		if _, ok := attachedSymbols[goProbeGroupSymbol{copyID: group.copyID, symbol: symbol}]; ok {
			log.Debug("skipping optional uprobe group because a conflicting symbol was attached",
				"function", symbol)
			return true
		}
	}
	return false
}

func recordGoProbeGroupSymbols(
	group resolvedGoProbeGroup,
	attachedSymbols map[goProbeGroupSymbol]struct{},
) {
	for _, candidate := range group.group.Probes {
		attachedSymbols[goProbeGroupSymbol{copyID: group.copyID, symbol: candidate.Symbol}] = struct{}{}
	}
}

func (i *instrumenter) instrumentOptionalGoProbeGroup(
	exe *link.Executable,
	exePath string,
	group ebpfcommon.GoProbeGroup,
) []io.Closer {
	return instrumentOptionalGoProbeGroup(group, func(_ string, probe *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
		return i.uprobe(exe, exePath, probe)
	})
}

func instrumentOptionalGoProbeGroup(
	group ebpfcommon.GoProbeGroup,
	attach goProbeAttacher,
) []io.Closer {
	log := ilog().With("probes", "instrumentOptionalGoProbeGroup", "group", group.Name)

	for _, candidate := range group.Probes {
		if candidate.Probe == nil ||
			candidate.Probe.Skip ||
			(candidate.Probe.Start == nil && candidate.Probe.End == nil) ||
			(candidate.Probe.End != nil && len(candidate.Probe.ReturnOffsets) == 0) {
			log.Debug("skipping optional uprobe group because a symbol was not resolved",
				"function", candidate.Symbol)
			return nil
		}
	}

	var closers []io.Closer
	for _, candidate := range group.Probes {
		if candidate.ProcessScoped {
			continue
		}

		log.Debug("going to instrument grouped function",
			"function", candidate.Symbol, "programs", candidate.Probe)

		attached, err := attach(candidate.Symbol, candidate.Probe)
		if err != nil || len(attached) == 0 {
			closeAllReverse(attached)
			closeAllReverse(closers)
			log.Debug("error instrumenting optional uprobe group",
				"function", candidate.Symbol, "error", err)
			return nil
		}

		closers = append(closers, attached...)
	}

	return closers
}

func (i *instrumenter) kprobes(p KprobesTracer) error {
	log := ilog().With("probes", "kprobes")
	for kfunc, kprobes := range p.KProbes() {
		log.Debug("going to add kprobe to function", "function", kfunc, "probes", kprobes)

		if err := i.kprobe(kfunc, kprobes); err != nil {
			if kprobes.Required {
				if i.metrics != nil {
					i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingKprobe)
				}
				return fmt.Errorf("instrumenting function %q: %w", kfunc, err)
			}

			log.Debug("error instrumenting kprobe", "function", kfunc, "error", err)
		}
	}

	return nil
}

func (i *instrumenter) kprobe(funcName string, programs ebpfcommon.ProbeDesc) error {
	if programs.Start != nil {
		kp, err := attachKprobe(funcName, programs.Start)
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingKprobe)
			}
			return fmt.Errorf("setting kprobe: %w", err)
		}
		i.closables = append(i.closables, kp)
	}

	if programs.End != nil {
		kp, err := attachKretprobe(funcName, programs.End)
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingKprobe)
			}
			return fmt.Errorf("setting kretprobe: %w", err)
		}
		i.closables = append(i.closables, kp)
	}

	return nil
}

type uprobeModule struct {
	lib       string
	instrPath string
	probes    []map[string][]*ebpfcommon.ProbeDesc
}

func (i *instrumenter) uprobeModules(p Tracer, pid app.PID, maps []*procfs.ProcMap, exePath string, exeIno uint64, log *slog.Logger) map[uint64]*uprobeModule {
	modules := map[uint64]*uprobeModule{}

	for lib, pMap := range p.UProbes() {
		baseLib, selected, err := matchVersionedUprobeLibrary(lib, maps)
		if err != nil {
			log.Warn("invalid version annotation for uprobe library", "lib", lib, "error", err)
			continue
		}
		if !selected {
			log.Debug("skipping version-mismatched uprobe library", "lib", lib)
			continue
		}

		lib = baseLib
		if missing, ok := missingUprobeLibraryPrerequisite(lib, maps); !ok {
			log.Debug("skipping uprobe library whose prerequisite is not loaded",
				"lib", lib, "prerequisite", missing)
			continue
		}

		log.Debug("finding library", "lib", lib)
		instrPath, instrumentedIno, mappedPath, found := resolveInstrPath(pid, lib, maps, exePath, exeIno)
		if found && mappedPath != "" {
			log.Debug("instrumenting library", "lib", lib, "path", mappedPath, "ino", instrumentedIno)
		}

		// We didn't find this library in the shared libraries, look up for the symbols in the executable directly
		if !found {
			// E.g. NodeJS uses OpenSSL but they ship it as statically linked in the node binary
			log.Debug(lib+" not linked, attempting to instrument executable", "path", instrPath)
		}

		mod, ok := modules[instrumentedIno]
		if ok {
			if filtered := dedupModuleProbes(mod.probes, pMap); len(filtered) > 0 {
				mod.probes = append(mod.probes, filtered)
			}
		} else {
			modules[instrumentedIno] = &uprobeModule{lib: lib, instrPath: instrPath, probes: []map[string][]*ebpfcommon.ProbeDesc{pMap}}
		}
	}

	return modules
}

// dedupModuleProbes filters out probe descriptors that would attach the same
// eBPF programs to the same symbol as an already-collected probe map for the
// module. This happens when several library entries (e.g. "node" and
// "libuv.so") resolve to the same file — typically through the
// instrument-the-executable fallback — and would otherwise attach the same
// program twice at the same offset, duplicating every event it emits.
func dedupModuleProbes(
	existing []map[string][]*ebpfcommon.ProbeDesc,
	pMap map[string][]*ebpfcommon.ProbeDesc,
) map[string][]*ebpfcommon.ProbeDesc {
	type probeKey struct {
		symbol     string
		matcher    ebpfcommon.SymbolMatcher
		start, end *ebpf.Program
	}

	seen := map[probeKey]struct{}{}

	for _, m := range existing {
		for sym, descs := range m {
			for _, d := range descs {
				seen[probeKey{sym, d.SymbolMatcher, d.Start, d.End}] = struct{}{}
			}
		}
	}

	filtered := make(map[string][]*ebpfcommon.ProbeDesc, len(pMap))

	for sym, descs := range pMap {
		kept := make([]*ebpfcommon.ProbeDesc, 0, len(descs))

		for _, d := range descs {
			if _, dup := seen[probeKey{sym, d.SymbolMatcher, d.Start, d.End}]; dup {
				continue
			}
			kept = append(kept, d)
		}

		if len(kept) > 0 {
			filtered[sym] = kept
		}
	}

	return filtered
}

// matchVersionedUprobeLibrary reports whether a (possibly annotated) library name should be
// instrumented for the given process.
// uprobeLibraryPrerequisites names, per instrumented library, another library
// that must be mapped by the process for its probes to be worth attaching.
// libruby's probes only correlate on Puma, which loads puma_http11 while
// booting.
var uprobeLibraryPrerequisites = map[string]string{
	"libruby": "puma_http11",
}

// missingUprobeLibraryPrerequisite reports whether a library's prerequisite is
// mapped by the process, returning the prerequisite that was not found.
func missingUprobeLibraryPrerequisite(lib string, maps []*procfs.ProcMap) (string, bool) {
	prerequisite, ok := uprobeLibraryPrerequisites[lib]
	if !ok {
		return "", true
	}

	if procs.LibPath(prerequisite, maps) == nil {
		return prerequisite, false
	}

	return "", true
}

func matchVersionedUprobeLibrary(name string, maps []*procfs.ProcMap) (string, bool, error) {
	baseName, constraints, hasConstraint, err := parseVersionAnnotation(name)
	if err != nil {
		return "", false, err
	}

	if !hasConstraint {
		return baseName, true, nil
	}

	libMap := procs.LibPath(baseName, maps)
	if libMap == nil {
		return baseName, false, nil
	}

	libVersion, ok := versionFromPath(libMap.Pathname)
	if !ok {
		return baseName, false, nil
	}

	return baseName, constraints.Check(libVersion), nil
}

// parseVersionAnnotation splits a library name that optionally carries a version constraint
// in square brackets, e.g. "_asyncio[>= 3.12]" → baseName="_asyncio", constraint=">=3.12".
// A name without brackets is returned unchanged with hasConstraint=false.
func parseVersionAnnotation(name string) (string, version.Constraints, bool, error) {
	start := strings.LastIndex(name, "[")
	if start < 0 || !strings.HasSuffix(name, "]") {
		return name, nil, false, nil
	}

	baseName := name[:start]
	if baseName == "" {
		return "", nil, false, fmt.Errorf("missing base name in %q", name)
	}

	rawConstraint := strings.TrimSpace(name[start+1 : len(name)-1])
	if rawConstraint == "" {
		return "", nil, false, fmt.Errorf("missing version constraint in %q", name)
	}

	constraints, err := version.NewConstraint(rawConstraint)
	if err != nil {
		return "", nil, false, err
	}

	return baseName, constraints, true, nil
}

// versionRe matches numeric version strings, with or without dots (e.g. "3.11", "311", "3").
var versionRe = regexp.MustCompile(`\d+(?:\.\d+)*`)

// versionFromPath extracts the first recognizable version from a library path by scanning
// each path component from right (most specific) to left (least specific). Dotted versions
// (e.g. "3.11" from "python3.11/") are prioritized over plain numbers (e.g. "311" from
// "cpython-311")
func versionFromPath(path string) (*version.Version, bool) {
	components := strings.Split(path, string(filepath.Separator))
	var dotted, plain []string

	for _, component := range slices.Backward(components) {
		for _, m := range versionRe.FindAllString(component, -1) {
			if strings.Contains(m, ".") {
				dotted = append(dotted, m)
			} else {
				plain = append(plain, m)
			}
		}
	}

	for _, candidate := range append(dotted, plain...) {
		if v, err := version.NewVersion(candidate); err == nil {
			return v, true
		}
	}

	return nil, false
}

func resolveExePath(pid app.PID) (string, uint64, error) {
	exePath := fmt.Sprintf("/proc/%d/exe", pid)

	info, err := os.Stat(exePath)
	if err != nil {
		return "", 0, err
	}

	stat, ok := info.Sys().(*syscall.Stat_t)

	if !ok {
		return "", 0, errors.New("can't extract executable stats")
	}

	return exePath, stat.Ino, nil
}

func resolveInstrPath(
	pid app.PID,
	lib string,
	maps []*procfs.ProcMap,
	exePath string,
	exeIno uint64,
) (string, uint64, string, bool) {
	if lib == "" {
		return exePath, exeIno, "", true
	}

	libMap := procs.LibPath(lib, maps)
	if libMap == nil {
		return exePath, exeIno, "", false
	}

	mappedPath := libMap.Pathname
	libInstrPath := fmt.Sprintf("/proc/%d/map_files/%x-%x", pid, libMap.StartAddr, libMap.EndAddr)
	if info, err := os.Stat(libInstrPath); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			return libInstrPath, stat.Ino, mappedPath, true
		}
	}

	if info, err := os.Stat(mappedPath); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			return mappedPath, stat.Ino, mappedPath, true
		}
	}

	return mappedPath, exeIno, mappedPath, true
}

func (i *instrumenter) uprobes(pid app.PID, p Tracer, maps []*procfs.ProcMap) error {
	log := ilog().With("probes", "uprobes")
	if len(maps) == 0 {
		log.Info("didn't find any process maps, not instrumenting shared libraries", "pid", pid)
		return nil
	}

	exePath, exeIno, err := resolveExePath(pid)
	if err != nil {
		return err
	}

	// Group all uprobes by module they should attach to.
	// Eg. node ssl and runtime probes attach to the same binary
	modules := i.uprobeModules(p, pid, maps, exePath, exeIno, log)

	for instrumentedIno, m := range modules {
		target, err := os.Open(m.instrPath)
		if err != nil {
			log.Debug("can't open uprobe target", "error", err)
			continue
		}
		defer target.Close()
		info, err := target.Stat()
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Ino != instrumentedIno {
			continue
		}
		// Symbol inspection and all attachment backends must resolve the same inode.
		m.instrPath = fmt.Sprintf("/proc/self/fd/%d", target.Fd())

		// We've already instrumented this module for the executable we have in hand, likely another earlier PID
		if i.hasModule(p, instrumentedIno) {
			log.Debug("already instrumented module for executable, ignoring...", "path", m.instrPath, "ino", instrumentedIno)
			continue
		}

		// Check if this is a library used by multiple executables. For example, a shared libssl.so between multiple executables.
		if p.AlreadyInstrumentedLib(instrumentedIno) {
			log.Debug("module already instrumented by other processes, incrementing reference count", "lib", m.lib, "path", m.instrPath, "ino", instrumentedIno)
			i.addModule(p, instrumentedIno)          // remember this mapping for linking/unlinking for this executable instance
			p.AddInstrumentedLibRef(instrumentedIno) // record one more use of this shared library
			continue
		}

		// the kernel puts uprobes in every process that maps the file, also ones started later
		skip, err := shouldSkipUprobes(m.instrPath)
		if err != nil {
			log.Debug("can't inspect uprobe target", "error", err)
			continue
		}
		if skip {
			log.Info("not attaching uprobes to an executable that verifies its own code at startup", "pid", pid)
			continue
		}

		libExe, err := link.OpenExecutable(m.instrPath)
		if err != nil {
			log.Debug("can't open executable for inspection", "error", err)
			continue
		}

		closers, instrumented := i.instrumentUprobeModule(libExe, m, log)
		if !instrumented {
			continue
		}

		log.Debug("adding module for instrumenter and incrementing reference count", "path", m.instrPath, "ino", instrumentedIno)

		// We bump the count of uses of the underlying shared library with a new executable
		p.RecordInstrumentedLib(instrumentedIno, closers)
		i.addModule(p, instrumentedIno)
	}

	return nil
}

func shouldSkipUprobes(path string) (bool, error) {
	f, err := elf.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	return procs.ShouldSkipUprobes(f), nil
}

func (i *instrumenter) instrumentUprobeModule(
	exe *link.Executable,
	module *uprobeModule,
	log *slog.Logger,
) ([]io.Closer, bool) {
	var moduleClosers []io.Closer
	instrumented := false

	offsetErrs, err := gatherOffsets(module.instrPath, module.probes, log)
	if err != nil {
		log.Debug("error gathering offsets", "error", err)
		return nil, false
	}

	for idx, probes := range module.probes {
		if offsetErrs[idx] != nil {
			log.Debug("error gathering offsets", "error", offsetErrs[idx])
			continue
		}

		closers, err := i.instrumentProbes(exe, module.instrPath, probes)
		if err != nil {
			log.Debug("error instrumenting probes", "error", err)
			continue
		}

		moduleClosers = append(moduleClosers, closers...)
		instrumented = true
	}

	return moduleClosers, instrumented
}

func (i *instrumenter) usdtProbes(pid app.PID, ns uint32, p Tracer, maps []*procfs.ProcMap) error {
	probesByLib := p.USDTProbes()
	if len(probesByLib) == 0 {
		return nil
	}

	if len(maps) == 0 {
		ilog().Debug("didn't find any process maps, not instrumenting USDT probes", "pid", pid)
		return nil
	}

	exePath, _, err := resolveExePath(pid)
	if err != nil {
		return err
	}

	var usdtClosers []io.Closer
	for lib, probes := range probesByLib {
		baseLib, selected, err := matchVersionedUprobeLibrary(lib, maps)
		if err != nil {
			ilog().Warn("invalid version annotation for USDT library", "lib", lib, "error", err)
			continue
		}
		if !selected {
			ilog().Debug("skipping version-mismatched USDT library", "lib", lib)
			continue
		}

		instrPath, _, mappedPath, found := resolveInstrPath(pid, baseLib, maps, exePath, 0)
		if !found {
			ilog().Debug("skipping USDT library not found in process maps", "pid", pid, "lib", baseLib)
			continue
		}

		target, err := os.Open(instrPath)
		if err != nil {
			ilog().Debug("can't open USDT target", "pid", pid, "path", instrPath, "error", err)
			continue
		}
		defer target.Close()
		instrPath = fmt.Sprintf("/proc/self/fd/%d", target.Fd())

		exe, err := link.OpenExecutable(instrPath)
		if err != nil {
			ilog().Debug("can't open executable for USDT instrumentation", "pid", pid, "path", instrPath, "error", err)
			continue
		}

		elfFile, err := elf.Open(instrPath)
		if err != nil {
			ilog().Debug("can't open ELF for USDT inspection", "pid", pid, "path", instrPath, "error", err)
			continue
		}

		fallbackBlocked := map[*ebpfcommon.USDTFallback]bool{}
		for _, probe := range probes {
			closers, err := i.instrumentUSDTProbe(exe, instrPath, elfFile, pid, ns, maps, mappedPath, probe)
			if probe.Fallback != nil {
				fallbackBlocked[probe.Fallback] = fallbackBlocked[probe.Fallback] || !errors.Is(err, errUSDTProbeNotFound)
			}
			if err != nil {
				if probe.Required {
					elfFile.Close()
					closeAll(usdtClosers)
					return err
				}
				ilog().Debug("error instrumenting optional USDT probe",
					"pid", pid,
					"lib", baseLib,
					"provider", probe.Provider,
					"name", probe.Name,
					"error", err,
				)
				continue
			}
			usdtClosers = append(usdtClosers, closers...)
		}

		for fallback, blocked := range fallbackBlocked {
			if blocked {
				continue
			}
			closers, err := i.instrumentUSDTFallback(exe, instrPath, elfFile, pid, fallback)
			if err != nil {
				ilog().Debug("can't instrument USDT fallback uprobes", "pid", pid, "lib", baseLib, "error", err)
				continue
			}
			ilog().Debug("USDT probes not found, instrumenting fallback uprobes", "pid", pid, "lib", baseLib)
			usdtClosers = append(usdtClosers, closers...)
		}

		elfFile.Close()
	}

	i.closables = append(i.closables, usdtClosers...)
	return nil
}

func (i *instrumenter) instrumentUSDTProbe(
	exe *link.Executable,
	exePath string,
	elfFile *elf.File,
	pid app.PID,
	ns uint32,
	maps []*procfs.ProcMap,
	mappedPath string,
	probe *ebpfcommon.USDTProbeDesc,
) ([]io.Closer, error) {
	if probe.Program == nil || probe.SpecsMap == nil || probe.IPMap == nil || probe.SpecManager == nil {
		return nil, errors.New("USDT probe is missing program, maps, or spec manager")
	}

	targets, err := collectUSDTTargets(elfFile, pid, maps, mappedPath, probe.Provider, probe.Name)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: %s:%s", errUSDTProbeNotFound, probe.Provider, probe.Name)
	}

	closers := make([]io.Closer, 0, len(targets))
	for _, target := range targets {
		specID, err := probe.SpecManager.ID(target.SpecKey, obiUSDTMaxSpecCnt)
		if err != nil {
			closeAll(closers)
			return nil, err
		}
		// USDT specs and manager IDs are append-only; link closers only delete IP map entries.
		if err := probe.SpecsMap.Put(specID, target.Spec); err != nil {
			closeAll(closers)
			return nil, fmt.Errorf("updating USDT spec map: %w", err)
		}
		ipMapPIDs := usdtIPMapPIDs(pid)
		insertedIPKeys := make([]obiUSDTIPKey, 0, len(ipMapPIDs))
		for _, mapPID := range ipMapPIDs {
			ipKey := obiUSDTIPKey{
				PID:       uint32(mapPID),
				Namespace: ns,
				IP:        target.AbsIP,
			}
			if err := probe.IPMap.Put(ipKey, specID); err != nil {
				_ = (usdtIPMapCleanup{ipMap: probe.IPMap, keys: insertedIPKeys}).Close()
				closeAll(closers)
				return nil, fmt.Errorf("updating USDT IP map: %w", err)
			}
			insertedIPKeys = append(insertedIPKeys, ipKey)
		}
		ipMapCleanup := usdtIPMapCleanup{ipMap: probe.IPMap, keys: insertedIPKeys}

		ilog().Debug("instrumenting USDT probe",
			"pid", pid,
			"namespace", ns,
			"ip_map_pids", ipMapPIDs,
			"provider", probe.Provider,
			"name", probe.Name,
			"spec_id", specID,
			"rel_ip", fmt.Sprintf("%#x", target.RelIP),
			"abs_ip", fmt.Sprintf("%#x", target.AbsIP),
			"sema_off", fmt.Sprintf("%#x", target.SemaOff),
		)

		up, err := uprobe.Attach(exe, exePath, probe.Program, uprobe.Options{
			Addresses:    []uint64{target.RelIP},
			PID:          uint32(pid),
			RefCtrOffset: target.SemaOff,
		})
		if err != nil {
			_ = ipMapCleanup.Close()
			closeAll(closers)
			return nil, fmt.Errorf("attaching USDT probe %s:%s at %#x: %w", probe.Provider, probe.Name, target.RelIP, err)
		}
		closers = append(closers, &usdtLinkCloser{link: up, cleanup: ipMapCleanup})
	}

	return closers, nil
}

func (i *instrumenter) instrumentUSDTFallback(
	exe *link.Executable,
	exePath string,
	elfFile *elf.File,
	pid app.PID,
	fallback *ebpfcommon.USDTFallback,
) ([]io.Closer, error) {
	addresses, err := usdtFallbackAddresses(elfFile, fallback)
	if err != nil {
		return nil, err
	}

	var closers []io.Closer
	for idx, probe := range fallback.Probes {
		// the return probe goes first, so no entry hit is left without its exit
		for _, attach := range []struct {
			program *ebpf.Program
			ret     bool
		}{{probe.Return, true}, {probe.Start, false}} {
			if attach.program == nil {
				continue
			}
			closer, err := uprobe.Attach(exe, exePath, attach.program, uprobe.Options{
				Addresses: addresses[idx],
				PID:       uint32(pid),
				Return:    attach.ret,
			})
			if err != nil {
				closeAll(closers)
				return nil, fmt.Errorf("attaching USDT fallback uprobe to %v: %w", probe.Symbols, err)
			}
			closers = append(closers, closer)
		}
	}

	return closers, nil
}

func usdtFallbackAddresses(elfFile *elf.File, fallback *ebpfcommon.USDTFallback) ([][]uint64, error) {
	syms, err := procs.FindExeSymbolsMatching(elfFile, func(name string) bool {
		return slices.ContainsFunc(fallback.Probes, func(probe ebpfcommon.USDTFallbackProbe) bool {
			return usdtFallbackProbeMatches(probe, name)
		})
	})
	if err != nil {
		return nil, fmt.Errorf("looking up USDT fallback symbols: %w", err)
	}

	addresses := make([][]uint64, len(fallback.Probes))
	for idx, probe := range fallback.Probes {
		for name, sym := range syms {
			if usdtFallbackProbeMatches(probe, name) {
				addresses[idx] = append(addresses[idx], sym.Off)
			}
		}
		if len(addresses[idx]) == 0 {
			return nil, fmt.Errorf("no USDT fallback symbol named %v, starting with %q, or ending in %q found", probe.Symbols, probe.SymbolPrefix, probe.SymbolSuffix)
		}
		slices.Sort(addresses[idx])
		addresses[idx] = slices.Compact(addresses[idx])
	}

	return addresses, nil
}

func usdtFallbackProbeMatches(probe ebpfcommon.USDTFallbackProbe, name string) bool {
	if probe.SymbolPrefix != "" && strings.HasPrefix(name, probe.SymbolPrefix) {
		return true
	}
	if probe.SymbolSuffix != "" && strings.HasSuffix(name, probe.SymbolSuffix) {
		return true
	}
	return slices.Contains(probe.Symbols, name)
}

func usdtIPMapPIDs(pid app.PID) []app.PID {
	pids := []app.PID{pid}
	seen := map[app.PID]struct{}{
		pid: {},
	}

	namespacedPIDs, err := findNamespacedPids(pid)
	if err != nil {
		ilog().Debug("can't read namespaced PIDs for USDT IP map", "pid", pid, "error", err)
		return pids
	}

	for _, nsPID := range namespacedPIDs {
		if _, ok := seen[nsPID]; ok {
			continue
		}
		seen[nsPID] = struct{}{}
		pids = append(pids, nsPID)
	}

	return pids
}

func (i *instrumenter) uprobe(
	exe *link.Executable,
	exePath string,
	probe *ebpfcommon.ProbeDesc,
) ([]io.Closer, error) {
	var closers []io.Closer

	if probe.Start != nil {
		up, err := uprobe.Attach(exe, exePath, probe.Start, uprobe.Options{
			Addresses: []uint64{probe.StartOffset},
			Cookie:    i.uprobeTarget,
		})
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingUprobe)
			}
			return closers, fmt.Errorf("setting uprobe (offset): %w", err)
		}

		closers = append(closers, up)
	}

	if probe.End != nil {
		if len(probe.ReturnOffsets) == 0 {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingUprobe)
			}
			return closers, errors.New("setting uretprobe (attaching to offset): missing return offsets")
		}

		// every RET instruction of the function shares one attachment
		up, err := uprobe.Attach(exe, exePath, probe.End, uprobe.Options{
			Addresses: probe.ReturnOffsets,
			Cookie:    i.uprobeTarget,
		})
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingUprobe)
			}
			return closers, fmt.Errorf("setting uretprobe (attaching to offset): %w", err)
		}

		closers = append(closers, up)
	}

	return closers, nil
}

func (i *instrumenter) sockfilters(p Tracer) error {
	for _, filter := range p.SocketFilters() {
		fd, err := attachSocketFilter(filter)
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingSockFilter)
			}
			return fmt.Errorf("attaching socket filter: %w", i.handleSockFilterErr(err, filter))
		}

		p.AddCloser(&ebpfcommon.Filter{Fd: fd})
	}

	return nil
}

func (i *instrumenter) handleSockFilterErr(originalErr error, filter *ebpf.Program) error {
	if !errors.Is(originalErr, unix.ENOMEM) {
		return originalErr
	}
	info, err := filter.Info()
	if err != nil {
		return fmt.Errorf("getting program info: %w", originalErr)
	}
	jitedSize, err := info.JitedSize()
	if err != nil {
		return fmt.Errorf("getting jited size: %w", originalErr)
	}
	return fmt.Errorf("%s, socket filter has a jited size of %d, consider increasing the value net.core.optmem_max kernel parameter to be larger then the program jited size, this will not affect existing sockets but only future ones created", originalErr.Error(), jitedSize)
}

func attachSocketFilter(filter *ebpf.Program) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err == nil {
		ssoErr := syscall.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, filter.FD())
		if ssoErr != nil {
			unix.Close(fd)
			return -1, ssoErr
		}
		return fd, nil
	}

	return -1, err
}

func (i *instrumenter) sockmsgs(p Tracer) error {
	for _, sockmsg := range p.SockMsgs() {
		slog.Info("Attaching sock msgs")
		err := link.RawAttachProgram(link.RawAttachProgramOptions{
			Target:  sockmsg.MapFD,
			Program: sockmsg.Program,
			Attach:  sockmsg.AttachAs,
		})
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingSockMsg)
			}
			return fmt.Errorf("attaching sock_msg program: %w", err)
		}

		p.AddCloser(&sockmsg)
	}

	return nil
}

func (i *instrumenter) sockops(p Tracer, cgroupPath string) error {
	for _, sockops := range p.SockOps() {
		slog.Info("Attaching sock ops")

		l, err := AttachCgroupSockOpsAtPath(sockops.Program, sockops.AttachAs, cgroupPath)
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingCgroup)
			}
			slog.Warn("could not attach sockops program, using best-effort TC tracking", "error", err)
			return nil
		}

		sockops.SockopsCgroup = l
		p.AddCloser(&sockops)
	}

	return nil
}

func (i *instrumenter) tracepoints(p KprobesTracer) error {
	for sfunc, sprobes := range p.Tracepoints() {
		slog.Debug("going to add syscall", "function", sfunc, "probes", sprobes)

		if err := i.tracepoint(sfunc, sprobes); err != nil {
			if sprobes.Required {
				if i.metrics != nil {
					i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorInvalidTracepoint)
				}
				return fmt.Errorf("instrumenting function %q: %w", sfunc, err)
			}

			slog.Debug("error instrumenting tracepoint", "function", sfunc, "error", err)
		}
	}

	return nil
}

func (i *instrumenter) tracepoint(funcName string, programs ebpfcommon.ProbeDesc) error {
	if programs.Start != nil {
		if !strings.Contains(funcName, "/") {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorInvalidTracepoint)
			}
			return errors.New("invalid tracepoint type, must contain / in the name to separate the type and function name")
		}
		parts := strings.Split(funcName, "/")
		kp, err := link.Tracepoint(parts[0], parts[1], programs.Start, nil)
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorInvalidTracepoint)
			}
			return fmt.Errorf("setting syscall: %w", err)
		}
		i.closables = append(i.closables, kp)
	}

	return nil
}

func (i *instrumenter) iters(p Tracer) error {
	for _, iter := range p.Iters() {
		slog.Debug("Attaching iterator", "program", iter.Program.String())

		lnk, err := link.AttachIter(link.IterOptions{
			Program: iter.Program,
		})
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingIter)
			}
			return fmt.Errorf("attaching iterator: %w", err)
		}
		iter.Link = lnk

		p.AddCloser(iter.Link)
	}

	return nil
}

func (i *instrumenter) tracing(p Tracer) error {
	for _, tracing := range p.Tracing() {
		slog.Debug("Attaching tracing program", "program", tracing.Program.String(), "attachAs", tracing.AttachAs)

		lnk, err := link.AttachTracing(link.TracingOptions{
			Program:    tracing.Program,
			AttachType: tracing.AttachAs,
		})
		if err != nil {
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorAttachingTracing)
			}
			return fmt.Errorf("attaching tracing program: %w", err)
		}
		tracing.Link = lnk

		p.AddCloser(tracing.Link)
	}

	return nil
}

func (i *instrumenter) hasModule(p Tracer, ino uint64) bool {
	slog.Debug("looking up module", "instrumenter", i, "ino", ino, "tracer", fmt.Sprintf("%T", p))
	_, ok := i.modules[tracerModule{tracer: p, ino: ino}]
	return ok
}

func (i *instrumenter) addModule(p Tracer, ino uint64) {
	slog.Debug("remembering module for", "instrumenter", i, "ino", ino, "tracer", fmt.Sprintf("%T", p))
	i.modules[tracerModule{tracer: p, ino: ino}] = struct{}{}
}

func isLittleEndian() bool {
	var a uint16 = 1

	return *(*byte)(unsafe.Pointer(&a)) == 1
}

func htons(a uint16) uint16 {
	if isLittleEndian() {
		var arr [2]byte
		binary.LittleEndian.PutUint16(arr[:], a)
		return binary.BigEndian.Uint16(arr[:])
	}
	return a
}

func processMaps(pid app.PID) ([]*procfs.ProcMap, error) {
	return procs.FindLibMaps(pid)
}

func symbolNames(probes map[string][]*ebpfcommon.ProbeDesc, matcher ebpfcommon.SymbolMatcher) []string {
	var names []string
	for name, descriptors := range probes {
		for _, descriptor := range descriptors {
			if descriptor.SymbolMatcher == matcher {
				names = append(names, name)
				break
			}
		}
	}
	return names
}

// gatherOffsets resolves the offsets of every probe map with a single scan of
// the executable's symbol tables. The returned slice holds the outcome of each
// probe map, so a failure in one map does not affect the others. The error
// return is set when the executable can't be read at all.
func gatherOffsets(
	instrPath string,
	probeMaps []map[string][]*ebpfcommon.ProbeDesc,
	log *slog.Logger,
) ([]error, error) {
	elfFile, err := elf.Open(instrPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open elf file %s: %w", instrPath, err)
	}

	defer elfFile.Close()

	return gatherOffsetsImpl(elfFile, probeMaps, instrPath, log)
}

func gatherOffsetsImpl(
	elfFile *elf.File,
	probeMaps []map[string][]*ebpfcommon.ProbeDesc,
	instrPath string,
	log *slog.Logger,
) ([]error, error) {
	exactNames := map[string]struct{}{}
	var substringNames []string
	for _, probes := range probeMaps {
		for _, name := range symbolNames(probes, ebpfcommon.SymbolMatcherExact) {
			if name != "" {
				exactNames[name] = struct{}{}
			}
		}
		substringNames = append(substringNames, symbolNames(probes, ebpfcommon.SymbolMatcherContains)...)
	}

	substringMatches := map[string]string{}
	syms, err := procs.FindExeSymbolsMatching(elfFile, func(name string) bool {
		_, matched := exactNames[name]
		for _, substring := range substringNames {
			if strings.Contains(name, substring) {
				// Keep the last ELF match, as the v1 substring lookup did.
				// The callback's name refers to memory unmapped after the scan.
				substringMatches[substring] = strings.Clone(name)
				matched = true
			}
		}
		return matched
	})
	if err != nil {
		return nil, fmt.Errorf("failed to lookup symbols for %s: %w", instrPath, err)
	}

	substringSyms := make(map[string]procs.Sym, len(substringMatches))
	for substring, name := range substringMatches {
		substringSyms[substring] = syms[name]
	}

	errs := make([]error, len(probeMaps))
	for i, probes := range probeMaps {
		errs[i] = resolveProbeOffsets(probes, syms, substringSyms, instrPath, log)
	}

	return errs, nil
}

func resolveProbeOffsets(
	probes map[string][]*ebpfcommon.ProbeDesc,
	exactSyms, substringSyms map[string]procs.Sym,
	instrPath string,
	log *slog.Logger,
) error {
	for symbolName, probeArray := range probes {
		for _, probe := range probeArray {
			syms := exactSyms
			if probe.SymbolMatcher == ebpfcommon.SymbolMatcherContains {
				syms = substringSyms
			}
			sym, ok := syms[symbolName]

			if !ok {
				probe.Skip = true
				if probe.Required {
					return fmt.Errorf("required symbol %s not found in %s", symbolName, instrPath)
				}
				log.Debug("skipping unresolved optional uprobe", "symbol", symbolName, "path", instrPath)
				continue
			}

			probe.Skip = false
			probe.StartOffset = sym.Off
			progData := readSymbolData(&sym)

			if progData == nil {
				if err := handleSymbolDataReadFailure(probe, symbolName, instrPath, log); err != nil {
					return err
				}
				continue
			}

			returns, err := goexec.FindReturnOffsets(sym.Off, progData)
			applyResolvedSymbolOffsets(probe, sym, returns, err, symbolName, instrPath, log)
			log.Debug("resolved uprobe symbol",
				"requested_symbol", symbolName,
				"matched_symbol", sym.Name,
				"path", instrPath,
				"offset", sym.Off,
				"offset_hex", fmt.Sprintf("0x%x", sym.Off),
				"size", sym.Len,
			)
		}
	}

	return nil
}

func applyResolvedSymbolOffsets(
	probe *ebpfcommon.ProbeDesc,
	sym procs.Sym,
	returnOffsets []uint64,
	returnErr error,
	symbolName string,
	instrPath string,
	log *slog.Logger,
) {
	probe.StartOffset = sym.Off
	if returnErr != nil {
		log.Debug("error finding return offsets", "symbol", symbolName, "path", instrPath, "matched_symbol", sym.Name, "error", returnErr)
		return
	}
	probe.ReturnOffsets = returnOffsets
}

func handleSymbolDataReadFailure(
	probe *ebpfcommon.ProbeDesc,
	symbolName string,
	instrPath string,
	log *slog.Logger,
) error {
	log.Debug("error reading symbol data", "symbol", symbolName, "path", instrPath)
	if probe.End == nil {
		return nil
	}

	probe.ReturnOffsets = nil
	if probe.Required {
		return fmt.Errorf("required symbol %s needs return offsets but symbol data could not be read from %s", symbolName, instrPath)
	}

	probe.Skip = true
	log.Debug("skipping optional uprobe because return offsets need symbol data", "symbol", symbolName, "path", instrPath)
	return nil
}

func (i *instrumenter) gatherGoOffsets(goProbes map[string][]*ebpfcommon.ProbeDesc) {
	log := ilog().With("probes", "gatherGoOffsets")

	for symbolName, descs := range goProbes {
		offsets, ok := i.offsets.Funcs[symbolName]

		if !ok || len(offsets) == 0 {
			// The program function is not in the detected offsets. Mark the
			// probes as Skip so instrumentProbes does not attempt to attach
			// them with Address=0, which would force cilium/ebpf to parse the
			// full ELF symbol table via lazyLoadSymbols and retain it on
			// Executable.cachedSymbols for the tracer's lifetime. Emit an
			// InstrumentationError with a symbol_not_found label to preserve
			// observability of missing symbols where they might've been
			// expected.
			log.Debug("ignoring function", "function", symbolName)
			for _, probe := range descs {
				probe.Skip = true
			}
			if i.metrics != nil {
				i.metrics.InstrumentationError(i.processName, imetrics.InstrumentationErrorSymbolNotFound)
			}
			continue
		}

		resolved := make([]*ebpfcommon.ProbeDesc, 0, len(descs)*len(offsets))
		for _, probe := range descs {
			resolvedForProbe := 0
			for _, offs := range offsets {
				if probe.End != nil && len(offs.Returns) == 0 {
					continue
				}
				probeCopy := *probe
				if !applyGoProbeOffset(&probeCopy, offs) {
					continue
				}
				resolved = append(resolved, &probeCopy)
				resolvedForProbe++
			}
			if resolvedForProbe == 0 {
				probeCopy := *probe
				if applyGoProbeOffset(&probeCopy, offsets[0]) {
					resolved = append(resolved, &probeCopy)
				}
			}
		}
		goProbes[symbolName] = resolved
	}
}

func applyGoProbeOffset(probe *ebpfcommon.ProbeDesc, offs goexec.FuncOffsets) bool {
	probe.Skip = false
	probe.StartOffset = offs.Start
	if probe.UsePadStart {
		probe.StartOffset = offs.PadStart
		probe.Skip = probe.StartOffset == 0 || offs.PadOffset == 0
	}
	probe.ReturnOffsets = append([]uint64(nil), offs.Returns...)
	return !probe.Skip
}

func (i *instrumenter) gatherGoProbeGroupOffsets(group ebpfcommon.GoProbeGroup) []resolvedGoProbeGroup {
	copyIDs := map[string]struct{}{}
	resolvedBySymbol := make(map[string]map[string][]goexec.FuncOffsets, len(group.Probes))
	for _, candidate := range group.Probes {
		byCopy := map[string][]goexec.FuncOffsets{}
		for _, offs := range i.offsets.Funcs[candidate.Symbol] {
			if candidate.Probe != nil && candidate.Probe.UsePadStart &&
				offs.Symbol != candidate.Symbol {
				continue
			}
			copyID, ok := goFunctionCopyID(candidate.Symbol, offs.Symbol)
			if !ok {
				continue
			}
			byCopy[copyID] = append(byCopy[copyID], offs)
			copyIDs[copyID] = struct{}{}
		}
		resolvedBySymbol[candidate.Symbol] = byCopy
	}

	orderedCopyIDs := make([]string, 0, len(copyIDs))
	for copyID := range copyIDs {
		orderedCopyIDs = append(orderedCopyIDs, copyID)
	}
	slices.Sort(orderedCopyIDs)

	resolvedGroups := make([]resolvedGoProbeGroup, 0, len(orderedCopyIDs))
	for _, copyID := range orderedCopyIDs {
		resolved := resolvedGoProbeGroup{
			copyID: copyID,
			group: ebpfcommon.GoProbeGroup{
				Name:         group.Name,
				RequiresAll:  append([]string(nil), group.RequiresAll...),
				RequiresAny:  append([]string(nil), group.RequiresAny...),
				ConflictsAny: append([]string(nil), group.ConflictsAny...),
			},
		}
		complete := true
		for _, candidate := range group.Probes {
			offsets := resolvedBySymbol[candidate.Symbol][copyID]
			if candidate.CalledFrom != "" {
				offsets = calledFunctionOffsets(
					offsets,
					resolvedBySymbol[candidate.CalledFrom][copyID],
				)
			}
			if candidate.Probe == nil || len(offsets) == 0 {
				complete = false
				break
			}
			for _, offs := range offsets {
				probeCopy := *candidate.Probe
				probeCopy.Cookie = i.uprobeTarget
				if !applyGoProbeOffset(&probeCopy, offs) {
					complete = false
					break
				}
				resolved.group.Probes = append(resolved.group.Probes, ebpfcommon.GoProbe{
					Symbol:        candidate.Symbol,
					Probe:         &probeCopy,
					ProcessScoped: candidate.ProcessScoped,
				})
			}
		}
		if complete {
			resolvedGroups = append(resolvedGroups, resolved)
		}
	}

	return resolvedGroups
}

func calledFunctionOffsets(callees, callers []goexec.FuncOffsets) []goexec.FuncOffsets {
	called := make([]goexec.FuncOffsets, 0, len(callees))
	for _, callee := range callees {
		for _, caller := range callers {
			if slices.Contains(caller.CallTargets, callee.Start) {
				called = append(called, callee)
				break
			}
		}
	}
	return called
}

func goFunctionCopyID(requestedName, resolvedName string) (string, bool) {
	if resolvedName == requestedName {
		return "", true
	}

	prefix, found := strings.CutSuffix(resolvedName, requestedName)
	if !found || !strings.HasSuffix(prefix, "/vendor/") {
		return "", false
	}
	return prefix, true
}

func readSymbolData(sym *procs.Sym) []byte {
	if sym.Prog == nil {
		return nil
	}

	data := make([]byte, sym.Len)

	_, err := sym.Prog.ReadAt(data, int64(sym.Off-sym.Prog.Off))
	if err != nil {
		fmt.Printf("Error loading symbol data: %v\n", err)
		return nil
	}

	return data
}
