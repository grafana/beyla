// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	common "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func ptlog() *slog.Logger { return slog.With("component", "ebpf.ProcessTracer") }

type instrumenter struct {
	key                   ExecutableKey
	uprobeTarget          uint64
	offsets               *goexec.Offsets
	closables             []io.Closer
	processScopedGoProbes []processScopedGoProbeRegistration
	modules               map[tracerModule]struct{}
	metrics               imetrics.Reporter
	processName           string
}

// Modules are tracked per tracer because each tracer attaches its own probes to
// a module and counts its own references to it.
type tracerModule struct {
	tracer Tracer
	ino    uint64
}

type uprobeTargetResolver interface {
	ResolveUprobeTarget(*link.Executable, string, uint64) (uint64, error)
	SetUprobeTargetOffsets(uint64, *goexec.Offsets) error
	RemoveUprobeTargetOffsets(uint64)
}

const goUprobeTargetProbeSymbol = "runtime.newproc1"

var errTracerStopped = errors.New("the process tracer is shutting down")

func loadSpec(eventContext *common.EBPFEventContext, bundle *common.SpecBundle, otelBPFFSPath string, idx int, cache *btf.Cache) error {
	if !runtimeAllocatedHashMapsAllowed(common.KernelVersion()) {
		preallocateHashMaps(bundle.Spec)
	}

	if err := ebpfconvenience.LoadSpec(
		bundle.Spec,
		bundle.Objects,
		bundle.Constants,
		eventContext.EBPFMaps,
		&eventContext.MapsLock,
		otelBPFFSPath,
		cache,
	); err != nil {
		return fmt.Errorf("loading spec %d: %w", idx, err)
	}

	return nil
}

func closeLoadedSpecs(bundles []*common.SpecBundle) {
	for _, bundle := range bundles {
		if c, ok := bundle.Objects.(io.Closer); ok {
			c.Close()
		}
	}
}

func unloadInternalMaps(eventContext *common.EBPFEventContext) {
	eventContext.MapsLock.Lock()
	defer eventContext.MapsLock.Unlock()

	for _, v := range eventContext.EBPFMaps {
		v.Close()
	}

	eventContext.EBPFMaps = make(map[string]*ebpf.Map)
}

func NewProcessTracer(tracerType ProcessTracerType, programs []Tracer, cfg *obi.Config, metrics imetrics.Reporter) *ProcessTracer {
	return &ProcessTracer{
		log:                       ptlog().With("type", tracerType),
		Programs:                  programs,
		Type:                      tracerType,
		Instrumentables:           map[ExecutableKey]*instrumenter{},
		instrumentableGenerations: map[ExecutableKey]uint64{},
		shutdownTimeout:           cfg.ShutdownTimeout,
		metrics:                   metrics,
		bpffsPath:                 cfg.EBPF.BPFFSPath,
		cgroupFSPath:              cfg.EBPF.CgroupFSPath,
	}
}

type tracerInstance struct {
	implType string
	done     atomic.Bool
}

func unfinishedTracerTypes(tracers []tracerInstance) []string {
	unfinished := make([]string, 0, len(tracers))
	for i := range tracers {
		if !tracers[i].done.Load() {
			unfinished = append(unfinished, tracers[i].implType)
		}
	}
	return unfinished
}

func (pt *ProcessTracer) Run(
	ctx context.Context,
	ebpfEventContext *common.EBPFEventContext,
	out *msg.Queue[[]request.Span],
) {
	pt.log.Debug("starting process tracer")

	// Searches for traceable functions
	trcrs := pt.Programs
	wg := sync.WaitGroup{}
	runningTracers := make([]tracerInstance, 0, len(trcrs))
	for i := range trcrs {
		idx := i
		t := trcrs[idx]
		wg.Add(1)
		runningTracers = append(runningTracers, tracerInstance{
			implType: reflect.TypeOf(t).String(),
		})
		go func() {
			defer wg.Done()
			t.Run(ctx, ebpfEventContext, out)
			runningTracers[idx].done.Store(true)
		}()
	}

	<-ctx.Done()

	var probesReleased atomic.Bool
	tracersEnded := make(chan struct{})
	go func() {
		pt.closeInstrumenters()
		probesReleased.Store(true)
		wg.Wait()
		close(tracersEnded)
	}()
	unloadInternalMaps(ebpfEventContext)

	hasWarned := false
	for {
		select {
		// notifying before OBI times out on finish
		case <-time.After(3 * tracefs.EffectiveShutdownTimeout(pt.shutdownTimeout) / 4):
			pt.log.Warn("some process tracers did not finish",
				"tracers", unfinishedTracerTypes(runningTracers), "probes_released", probesReleased.Load())
			hasWarned = true
		case <-tracersEnded:
			if hasWarned {
				pt.log.Info("all process tracers finished")
			}
			return
		}
	}
}

func (pt *ProcessTracer) makeOtelBPFFSPath() (string, error) {
	otelPath := path.Join(pt.bpffsPath, "otel")

	if err := os.MkdirAll(otelPath, 0o1700); err != nil {
		return "", fmt.Errorf("creating bpffs otel path: %w", err)
	}
	if err := unix.Faccessat(
		unix.AT_FDCWD,
		otelPath,
		unix.R_OK|unix.W_OK|unix.X_OK,
		unix.AT_EACCESS,
	); err != nil {
		return "", fmt.Errorf("accessing bpffs otel path: %w", err)
	}

	return otelPath, nil
}

func (pt *ProcessTracer) setupOtelBPFFSPath(bundles []*common.SpecBundle) string {
	// Set up BPF FS path once for all specs
	otelBPFFSPath, err := pt.makeOtelBPFFSPath()

	if err == nil {
		return otelBPFFSPath
	}

	log := ptlog()

	log.Warn("creating or accessing OTEL namespace in bpffs failed (is bpffs mounted and accessible?)",
		"bpffs_path", pt.bpffsPath, "err", err)

	log.Warn("OBI will use process-internal maps; external features depending on pinned maps (e.g., profile correlation) will be disabled")

	// disable pinning for ALL specs
	for _, bundle := range bundles {
		for _, v := range bundle.Spec.Maps {
			if v.Pinning == ebpf.PinByName {
				v.Pinning = ebpfconvenience.PinInternal
			}
		}
	}

	return ""
}

func setupBPFMapSizes(spec *ebpf.CollectionSpec, cfg *obi.Config) {
	cookiesDeclared := trackedSockCookiesSize(spec)

	ebpfconvenience.SetupMapSizes(spec, cfg.EBPF.MapsConfig.GlobalScaleFactor)

	keepTrackedSockCookiesAtLeast(spec, cookiesDeclared)
}

// tracked_sock_cookies mirrors sock_dir membership and sockhashes are not
// resizable: a shadow map smaller than the sockhash would evict cookies of
// live sockets, silently disarming the FIONREAD compensation
func trackedSockCookiesSize(spec *ebpf.CollectionSpec) uint32 {
	if cookies := spec.Maps["tracked_sock_cookies"]; cookies != nil {
		return cookies.MaxEntries
	}
	return 0
}

func keepTrackedSockCookiesAtLeast(spec *ebpf.CollectionSpec, declared uint32) {
	if cookies := spec.Maps["tracked_sock_cookies"]; cookies != nil && cookies.MaxEntries < declared {
		cookies.MaxEntries = declared
	}
}

// before 6.1 the verifier WARNs (or rejects, on PREEMPT_RT) tracing programs using non-preallocated hash maps
func runtimeAllocatedHashMapsAllowed(major, minor int) bool {
	return major > 6 || (major == 6 && minor >= 1)
}

func preallocateHashMaps(spec *ebpf.CollectionSpec) {
	for _, m := range spec.Maps {
		switch m.Type {
		case ebpf.Hash, ebpf.PerCPUHash, ebpf.HashOfMaps:
			m.Flags &^= unix.BPF_F_NO_PREALLOC
		}
	}
}

func (pt *ProcessTracer) loadAndAssign(eventContext *common.EBPFEventContext, p Tracer, cfg *obi.Config, cache *btf.Cache) error {
	uprobe.ConfigureMulti(cfg.EBPF.DisableUprobeMulti)
	p.SetEventContext(eventContext)

	bundles, err := p.LoadSpecs()
	if err != nil {
		return fmt.Errorf("loading eBPF program specs: %w", err)
	}

	otelBPFFSPath := pt.setupOtelBPFFSPath(bundles)

	for i, bundle := range bundles {
		// set max entries map using user defined values
		setupBPFMapSizes(bundle.Spec, cfg)
		uprobe.PrepareSpecs(bundle.Spec)

		if err := loadSpec(eventContext, bundle, otelBPFFSPath, i, cache); err != nil {
			closeLoadedSpecs(bundles[:i])
			return err
		}
	}

	return nil
}

func (pt *ProcessTracer) loadTracer(eventContext *common.EBPFEventContext, p Tracer, log *slog.Logger, cfg *obi.Config, cache *btf.Cache) (retErr error) {
	plog := log.With("program", reflect.TypeOf(p))
	plog.Debug("loading eBPF program", "type", pt.Type)

	i := instrumenter{} // dummy instrumenter to setup the kprobes, socket filters and tracepoint probes

	defer func() {
		if retErr == nil {
			return
		}

		closeAll(i.closables)
		retErr = errors.Join(retErr, p.Close())
	}()

	err := pt.loadAndAssign(eventContext, p, cfg, cache)

	if err != nil && (strings.Contains(err.Error(), "unknown func bpf_probe_write_user") ||
		strings.Contains(err.Error(), "cannot use helper bpf_probe_write_user")) {
		plog.Warn("Failed to enable Go write memory distributed tracing context-propagation " +
			"and/or log enricher on a Linux Kernel without write memory support. " +
			"To avoid seeing this message, please ensure you have correctly mounted /sys/kernel/security " +
			"and ensure OBI has the SYS_ADMIN linux capability. " +
			"For more details set OTEL_EBPF_LOG_LEVEL=DEBUG.")

		common.IntegrityModeOverride = true
		err = pt.loadAndAssign(eventContext, p, cfg, cache)
	}

	if err != nil {
		printVerifierErrorInfo(err)
		return fmt.Errorf("loading and assigning BPF objects: %w", err)
	}

	// Kprobes to be used for native instrumentation points
	if err := i.kprobes(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	// Tracepoints support
	if err := i.tracepoints(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}
	p.AddCloser(i.closables...)
	i.closables = nil

	// Sock filters support
	if err := i.sockfilters(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	// Sock_msg support
	if err := i.sockmsgs(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	// Sockops support
	if err := i.sockops(p, pt.cgroupFSPath); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	if err := i.iters(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	if err := i.tracing(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	return nil
}

func (pt *ProcessTracer) loadTracers(eventContext *common.EBPFEventContext, cfg *obi.Config) error {
	eventContext.LoadLock.Lock()
	defer eventContext.LoadLock.Unlock()

	log := ptlog()

	loadedPrograms := make([]Tracer, 0, len(pt.Programs))

	cache := btf.NewCache()

	for idx, p := range pt.Programs {
		if err := pt.loadTracer(eventContext, p, log, cfg, cache); err != nil {
			log.Warn("couldn't load tracer", "error", err, "required", p.Required())
			if p.Required() {
				pt.Programs = append(loadedPrograms, pt.Programs[idx+1:]...)
				return err
			}
		} else {
			loadedPrograms = append(loadedPrograms, p)
			eventContext.Capabilities |= p.Capabilities()
		}
	}

	pt.Programs = loadedPrograms

	return nil
}

func (pt *ProcessTracer) Init(eventContext *common.EBPFEventContext, cfg *obi.Config) error {
	return pt.loadTracers(eventContext, cfg)
}

// Close releases a loaded process tracer that will not be started.
func (pt *ProcessTracer) Close() error {
	pt.closeOnce.Do(func() {
		pt.closeInstrumenters()
		for _, program := range pt.Programs {
			pt.closeErr = errors.Join(pt.closeErr, program.Close())
		}
	})
	return pt.closeErr
}

func (pt *ProcessTracer) NewExecutableInstance(ie *Instrumentable) error {
	key := ExecutableKey{Dev: ie.FileInfo.Dev(), Ino: ie.FileInfo.Ino()}
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	if pt.stopped {
		return errTracerStopped
	}

	if i, ok := pt.Instrumentables[key]; ok {
		maps, err := processMaps(ie.FileInfo.Pid())
		if err != nil {
			return err
		}
		for _, p := range pt.Programs {
			p.ProcessBinary(ie.FileInfo)
			// Uprobes to be used for native module instrumentation points
			if err := i.uprobes(ie.FileInfo.Pid(), p, maps); err != nil {
				printVerifierErrorInfo(err)
				return err
			}
			if err := i.usdtProbes(ie.FileInfo.Pid(), ie.FileInfo.Ns(), p, maps); err != nil {
				printVerifierErrorInfo(err)
				return err
			}
		}
	} else {
		pt.log.Warn("Attempted to update non-existent tracer", "path", ie.FileInfo.CmdExePath(), "pid", ie.FileInfo.Pid())
	}

	return nil
}

// NewExecutable attaches probes to the executable that ie was inspected from, and
// fails if its process no longer runs it. The supplied link.Executable is ignored.
//
// Deprecated: Use [ProcessTracer.NewExecutableFile] instead.
func (pt *ProcessTracer) NewExecutable(_ *link.Executable, ie *Instrumentable) error {
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	if pt.stopped {
		return errTracerStopped
	}

	file, err := ie.FileInfo.OpenExecutable()
	if err != nil {
		return err
	}
	defer file.Close()

	return pt.attachExecutableFile(file, ie)
}

// NewExecutableFile attaches to a pinned executable. The caller owns file and must
// keep it open until this method returns.
func (pt *ProcessTracer) NewExecutableFile(file *os.File, ie *Instrumentable) error {
	// held for the whole attachment so shutdown either waits for it or rejects it
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	if pt.stopped {
		return errTracerStopped
	}

	return pt.attachExecutableFile(file, ie)
}

func (pt *ProcessTracer) attachExecutableFile(file *os.File, ie *Instrumentable) error {
	exePath := fmt.Sprintf("/proc/self/fd/%d", file.Fd())
	exe, err := link.OpenExecutable(exePath)
	if err != nil {
		return err
	}

	return pt.attachExecutable(exe, exePath, ie)
}

// The caller holds instrumentablesMu for the entire attachment and commit, and the
// file of exe open: it holds the inode until the probes do.
func (pt *ProcessTracer) attachExecutable(exe *link.Executable, exePath string, ie *Instrumentable) error {
	i := instrumenter{
		key:         ExecutableKey{Dev: ie.FileInfo.Dev(), Ino: ie.FileInfo.Ino()},
		offsets:     ie.Offsets, // this is needed for the function offsets, not fields
		modules:     map[tracerModule]struct{}{},
		metrics:     pt.metrics,
		processName: ie.FileInfo.ExecutableName(),
	}
	committed := false
	offsetsRegistered := false
	defer func() {
		// an uncommitted instrumenter owns probes nobody else will ever close
		if !committed {
			pt.removeUprobeTargetOffsets(i.uprobeTarget)
			pt.unlinkInstrumenter(&i)
			if offsetsRegistered {
				keepExecutable := pt.Instrumentables[i.key] != nil
				for _, p := range pt.Programs {
					if rb, ok := p.(uncommittedOffsetsRollbacker); ok {
						rb.RollbackUncommittedOffsets(ie.FileInfo, keepExecutable)
					}
				}
			}
		}
	}()

	maps, err := processMaps(ie.FileInfo.Pid())
	if err != nil {
		return err
	}

	for _, p := range pt.Programs {
		p.RegisterOffsets(ie.FileInfo, ie.Offsets)
	}
	offsetsRegistered = true

	target, err := pt.resolveUprobeTarget(exe, exePath, ie.Offsets)
	if err != nil {
		return err
	}
	if target != 0 {
		if existing := pt.instrumenterForUprobeTarget(target); existing != nil {
			for _, p := range pt.Programs {
				if err := existing.uprobes(ie.FileInfo.Pid(), p, maps); err != nil {
					printVerifierErrorInfo(err)
					return err
				}

				if err := existing.usdtProbes(ie.FileInfo.Pid(), ie.FileInfo.Ns(), p, maps); err != nil {
					printVerifierErrorInfo(err)
					return err
				}
			}

			pt.commitInstrumenterForKey(i.key, existing, ie)
			committed = true
			return nil
		}

		i.uprobeTarget = target
		if err := pt.setUprobeTargetOffsets(target, ie.Offsets); err != nil {
			return fmt.Errorf("setting the Go offsets: %w", err)
		}
	}

	goProbesAttached := false
	for _, p := range pt.Programs {
		// Go style Uprobes
		attached := len(i.closables)
		if err := i.goprobes(exe, exePath, p); err != nil {
			printVerifierErrorInfo(err)
			return err
		}
		goProbesAttached = goProbesAttached || len(i.closables) > attached

		// Uprobes to be used for native module instrumentation points
		if err := i.uprobes(ie.FileInfo.Pid(), p, maps); err != nil {
			printVerifierErrorInfo(err)
			return err
		}

		if err := i.usdtProbes(ie.FileInfo.Pid(), ie.FileInfo.Ns(), p, maps); err != nil {
			printVerifierErrorInfo(err)
			return err
		}
	}

	if i.uprobeTarget != 0 && !goProbesAttached {
		// nothing holds the inode once this returns, its address may be reused
		pt.removeUprobeTargetOffsets(i.uprobeTarget)
		i.uprobeTarget = 0
		i.processScopedGoProbes = nil
	}

	pt.commitInstrumenter(&i, ie)
	committed = true

	return nil
}

// The target is 0 if no tracer or function needs one.
func (pt *ProcessTracer) resolveUprobeTarget(
	exe *link.Executable,
	exePath string,
	offsets *goexec.Offsets,
) (uint64, error) {
	if pt.Type != Go || offsets == nil {
		return 0, nil
	}

	address, ok := uprobeTargetProbeAddress(offsets)
	if !ok {
		return 0, nil
	}

	for _, p := range pt.Programs {
		resolver, ok := p.(uprobeTargetResolver)
		if !ok {
			continue
		}

		target, err := resolver.ResolveUprobeTarget(exe, exePath, address)
		if err != nil {
			return 0, fmt.Errorf("resolving the Go uprobe target: %w", err)
		}

		return target, nil
	}

	return 0, nil
}

func uprobeTargetProbeAddress(offsets *goexec.Offsets) (uint64, bool) {
	if probes := offsets.Funcs[goUprobeTargetProbeSymbol]; len(probes) > 0 {
		return probes[0].Start, true
	}
	for _, probes := range offsets.Funcs {
		if len(probes) > 0 {
			return probes[0].Start, true
		}
	}
	return 0, false
}

func (pt *ProcessTracer) setUprobeTargetOffsets(target uint64, offsets *goexec.Offsets) error {
	for _, p := range pt.Programs {
		if resolver, ok := p.(uprobeTargetResolver); ok {
			if err := resolver.SetUprobeTargetOffsets(target, offsets); err != nil {
				return err
			}
		}
	}
	return nil
}

func (pt *ProcessTracer) removeUprobeTargetOffsets(target uint64) {
	for _, p := range pt.Programs {
		if resolver, ok := p.(uprobeTargetResolver); ok && target != 0 {
			resolver.RemoveUprobeTargetOffsets(target)
		}
	}
}

// the instrumentable maps below are read and written with instrumentablesMu held by the caller
func (pt *ProcessTracer) instrumenterForUprobeTarget(target uint64) *instrumenter {
	for _, i := range pt.Instrumentables {
		if i.uprobeTarget == target {
			return i
		}
	}

	return nil
}

func (pt *ProcessTracer) commitInstrumenter(i *instrumenter, ie *Instrumentable) {
	pt.commitInstrumenterForKey(i.key, i, ie)
}

func (pt *ProcessTracer) commitInstrumenterForKey(key ExecutableKey, i *instrumenter, ie *Instrumentable) {
	if previous := pt.Instrumentables[key]; previous != nil && previous != i {
		pt.removeInstrumenter(key, previous)
	}
	if pt.Instrumentables == nil {
		pt.Instrumentables = map[ExecutableKey]*instrumenter{}
	}
	pt.Instrumentables[key] = i
	ie.ExecutableGeneration = pt.recordExecutableGeneration(key)
	i.registerProcessScopedGoProbes(key)
	for _, p := range pt.Programs {
		if executableTracer, ok := p.(executableScopedTracer); ok {
			executableTracer.RegisterExecutable(ie.FileInfo)
		}
	}
}

func (pt *ProcessTracer) recordExecutableGeneration(key ExecutableKey) uint64 {
	pt.nextExecutableGeneration++
	if pt.nextExecutableGeneration == 0 {
		pt.nextExecutableGeneration++
	}
	if pt.instrumentableGenerations == nil {
		pt.instrumentableGenerations = map[ExecutableKey]uint64{}
	}
	pt.instrumentableGenerations[key] = pt.nextExecutableGeneration

	return pt.nextExecutableGeneration
}

func (pt *ProcessTracer) UnlinkExecutable(info *exec.FileInfo, generation uint64) {
	key := ExecutableKey{Dev: info.Dev(), Ino: info.Ino()}
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	i, ok := pt.Instrumentables[key]
	if !ok {
		pt.log.Warn("Unable to find executable to unlink",
			"path", info.CmdExePath(),
			"pid", info.Pid(),
			"inode", info.Ino())
		return
	}
	currentGeneration := pt.instrumentableGenerations[key]
	if currentGeneration != generation {
		pt.log.Debug("Ignoring stale executable unlink",
			"path", info.CmdExePath(),
			"pid", info.Pid(),
			"inode", info.Ino(),
			"generation", generation,
			"current_generation", currentGeneration)
		return
	}

	pt.removeInstrumenter(key, i)
}

// executableScopedTracer keeps state shared by all processes of an executable
// while the executable is instrumented.
type executableScopedTracer interface {
	RegisterExecutable(*exec.FileInfo)
	UnregisterExecutable(dev, ino uint64)
}

// uncommittedOffsetsRollbacker cleans up BPF map state written during
// RegisterOffsets if probe attachment fails before the executable is committed.
type uncommittedOffsetsRollbacker interface {
	RollbackUncommittedOffsets(fileInfo *exec.FileInfo, keepExecutable bool)
}

func (pt *ProcessTracer) removeInstrumenter(key ExecutableKey, i *instrumenter) {
	pt.unregisterExecutable(key)
	delete(pt.Instrumentables, key)
	delete(pt.instrumentableGenerations, key)
	for _, remaining := range pt.Instrumentables {
		if remaining == i {
			return
		}
	}
	pt.removeUprobeTargetOffsets(i.uprobeTarget)
	pt.unlinkInstrumenter(i)
}

func (pt *ProcessTracer) unregisterExecutable(key ExecutableKey) {
	for _, p := range pt.Programs {
		if processScopedTracer, ok := p.(processScopedGoProbeTracer); ok {
			processScopedTracer.UnregisterProcessScopedGoProbes(key.Dev, key.Ino)
		}
		if executableTracer, ok := p.(executableScopedTracer); ok {
			executableTracer.UnregisterExecutable(key.Dev, key.Ino)
		}
	}
}

// closes in parallel: the kernel waits several RCU grace periods per probe
func (pt *ProcessTracer) unlinkInstrumenter(i *instrumenter) {
	var wg sync.WaitGroup
	for _, c := range i.closables {
		wg.Go(func() {
			if err := c.Close(); err != nil {
				pt.log.Debug("Unable to close on unlink", "closable", c)
			}
		})
	}
	for m := range i.modules {
		wg.Go(func() { m.tracer.UnlinkInstrumentedLib(m.ino) })
	}
	wg.Wait()
}

// probes still open at exit are released one by one by the kernel. Waits for an
// attachment that already started and rejects the ones that have not. The offsets
// stay: the tracers may be closing their maps, and no new probe can look them up
func (pt *ProcessTracer) closeInstrumenters() {
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	pt.stopped = true

	for key := range pt.Instrumentables {
		pt.unregisterExecutable(key)
	}

	var wg sync.WaitGroup
	for _, i := range pt.distinctInstrumenters() {
		wg.Go(func() { pt.unlinkInstrumenter(i) })
	}
	wg.Wait()
	clear(pt.Instrumentables)
	clear(pt.instrumentableGenerations)
}

// executables sharing a uprobe target share one instrumenter
func (pt *ProcessTracer) distinctInstrumenters() []*instrumenter {
	seen := make(map[*instrumenter]struct{}, len(pt.Instrumentables))
	distinct := make([]*instrumenter, 0, len(pt.Instrumentables))
	for _, i := range pt.Instrumentables {
		if _, ok := seen[i]; ok {
			continue
		}
		seen[i] = struct{}{}
		distinct = append(distinct, i)
	}
	return distinct
}

func printVerifierErrorInfo(err error) {
	if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
		_, _ = fmt.Fprintf(os.Stderr, "Error Log:\n %v\n", strings.Join(ve.Log, "\n"))
	}
}

func RunUtilityTracer(ctx context.Context, eventContext *common.EBPFEventContext, p UtilityTracer, cfg *obi.Config) error {
	uprobe.ConfigureMulti(cfg.EBPF.DisableUprobeMulti)
	i := instrumenter{}
	plog := ptlog()
	plog.Debug("loading independent eBPF program")

	bundles, err := p.LoadSpecs()
	if err != nil {
		return fmt.Errorf("loading eBPF program specs: %w", err)
	}

	for idx, bundle := range bundles {
		// Utility tracers don't pin maps (empty pin path), so no pinned
		// map conflicts are possible — the empty path is intentional.
		setupBPFMapSizes(bundle.Spec, cfg)
		uprobe.PrepareSpecs(bundle.Spec)
		if err := loadSpec(eventContext, bundle, "", idx, nil); err != nil {
			closeLoadedSpecs(bundles[:idx])
			printVerifierErrorInfo(err)
			return err
		}
	}

	if err := i.kprobes(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	if err := i.tracepoints(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}
	p.AddCloser(i.closables...)

	go p.Run(ctx)

	return nil
}
