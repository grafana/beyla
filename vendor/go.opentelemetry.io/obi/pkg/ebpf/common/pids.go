// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"log/slog"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/idgen"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

type PIDType uint8

const (
	PIDTypeKProbes PIDType = 1 << iota
	PIDTypeGo
)

// injectable functions (can be replaced in tests). It reads the
// current process namespace from the /proc filesystem. It is required to
// choose to filter traces using whether the User-space or Host-space PIDs
var readNamespacePIDs = procs.FindNamespacedPids

var pidsFilterMonoNow = timing.MonoTimeNow

// Spans are filtered as soon as the ring buffer reader parses them, at most two
// flush intervals after capture. Removed entries stay this long so those spans
// still find their process; this only bounds memory, admission is decided by
// comparing span timestamps against removedAt
const pidRemovalRetention = 5 * time.Minute

// at 1000 forks/s entries outlive discovery's default poll interval plus minimum process age
const forkedChildrenCapacity = 1 << 14

type PIDInfo struct {
	fileInfo       *exec.FileInfo
	pidTypes       PIDType
	otherKnownPids []app.PID
	// zero while the process lives; the CLOCK_MONOTONIC instant it was
	// blocked at otherwise, comparable against BPF span timestamps
	removedAt time.Duration
	// the process that held this pid before, kept while its spans may still arrive
	previous *PIDInfo
	// when that previous process was removed: older spans are not this process's
	since time.Duration
}

type forkedChildKey struct {
	ns  uint32
	pid app.PID
}

type forkedChild struct {
	fileInfo *exec.FileInfo
	pidTypes PIDType
	forkedAt time.Duration
	execAt   time.Duration
}

type ServiceFilter interface {
	AllowPID(app.PID, uint32, *exec.FileInfo, PIDType)
	BlockPID(app.PID, uint32)
	ValidPID(app.PID, uint32, PIDType) bool
	Filter(inputSpans []request.Span) []request.Span
	CurrentPIDs(PIDType) map[uint32]map[app.PID]svc.Attrs
	ProcPIDs(PIDType) []app.PID
}

// ForkedProcessTracker admits children forked before discovery polls them
type ForkedProcessTracker interface {
	AllowForkedChild(child, parent request.PidInfo, at time.Duration)
	EndForkedChild(child request.PidInfo, at time.Duration)
}

// OTelTracesPIDFilter is the BPF filter of the processes exporting OTLP traces, by
// the pid OBI's /proc numbers them with. PIDsFilter calls it under its own lock.
// Implementations may provide Forget(app.PID) error to distinguish removal from
// a live non-exporter. Otherwise removal calls Mark(pid, false).
type OTelTracesPIDFilter interface {
	// Marked reports whether the pid was last written as exporting
	Marked(pid app.PID) bool
	Mark(pid app.PID, exportsTraces bool) error
}

// PIDsFilter keeps a thread-safe copy of the PIDs whose traces are allowed to
// be forwarded. Its Filter method filters the request.Span instances whose
// PIDs are not in the allowed list.
type PIDsFilter struct {
	log     *slog.Logger
	current map[uint32]map[app.PID]PIDInfo
	// live processes by the pid AllowPID received, which OBI's /proc numbers
	// uniquely; unlike current, two processes' aliases cannot share a key here
	procs               map[app.PID]PIDType
	mux                 *sync.RWMutex
	ignoreOtel          bool
	ignoreOtelSpan      bool
	defaultOtlpGRPCPort int
	metrics             imetrics.Reporter
	// readers only Peek it under the read lock: Get would reorder it
	forked              *simplelru.LRU[forkedChildKey, forkedChild]
	otelTracesPIDFilter OTelTracesPIDFilter
}

func NewPIDsFilter(c *services.DiscoveryConfig, log *slog.Logger, metrics imetrics.Reporter) *PIDsFilter {
	// only fails for a non-positive size
	forked, _ := simplelru.NewLRU[forkedChildKey, forkedChild](forkedChildrenCapacity, nil)
	return &PIDsFilter{
		log:                 log,
		current:             map[uint32]map[app.PID]PIDInfo{},
		procs:               map[app.PID]PIDType{},
		mux:                 &sync.RWMutex{},
		ignoreOtel:          c.ExcludeOTelInstrumentedServices,
		ignoreOtelSpan:      c.ExcludeOTelInstrumentedServicesSpanMetrics,
		defaultOtlpGRPCPort: c.DefaultOtlpGRPCPort,
		metrics:             metrics,
		forked:              forked,
	}
}

func (pf *PIDsFilter) AllowPID(pid app.PID, ns uint32, fi *exec.FileInfo, pidType PIDType) {
	pf.mux.Lock()
	defer pf.mux.Unlock()
	pf.addPID(pid, ns, fi, pidType)
}

func (pf *PIDsFilter) BlockPID(pid app.PID, ns uint32) {
	pf.mux.Lock()
	defer pf.mux.Unlock()
	pf.removePID(pid, ns)
}

// SetOTelTracesPIDFilter installs the BPF filter of trace-exporting processes and
// writes every live process to it. The filter must not call back into PIDsFilter.
func (pf *PIDsFilter) SetOTelTracesPIDFilter(filter OTelTracesPIDFilter) {
	pf.mux.Lock()
	defer pf.mux.Unlock()

	pf.otelTracesPIDFilter = filter
	pf.forEachLiveProcess(pf.updateOTelTracesPID)
}

func (pf *PIDsFilter) RemoveOTelTracesPIDFilter() {
	pf.mux.Lock()
	pf.otelTracesPIDFilter = nil
	pf.mux.Unlock()
}

func (pf *PIDsFilter) updateOTelTracesPID(pid app.PID, fi *exec.FileInfo) {
	if pf.otelTracesPIDFilter == nil {
		return
	}
	exportsTraces := pf.ignoreOtel && fi != nil && fi.ExportsOTelTraces()
	if err := pf.otelTracesPIDFilter.Mark(pid, exportsTraces); err != nil {
		pf.log.Debug("updating the trace-exporting PID filter", "pid", pid, "error", err)
	}
}

// Marks every live process of the exporter's classification.
// It scans once, when the classification is first detected as
// exporting, and again only to retry an exporter whose mark failed.
func (pf *PIDsFilter) syncOTelTracesPIDs(span *request.Span, fi *exec.FileInfo, detected bool) {
	if pf.otelTracesPIDFilter == nil {
		return
	}

	if detected || pf.unmarkedExporter(span, fi) {
		pf.forEachLiveProcess(func(pid app.PID, shared *exec.FileInfo) {
			if shared == fi {
				pf.updateOTelTracesPID(pid, fi)
			}
		})
	}
}

// Whether the span comes from a registered, live process of the classification whose
// mark is missing.
func (pf *PIDsFilter) unmarkedExporter(span *request.Span, fi *exec.FileInfo) bool {
	info, ok := pf.current[span.Pid.Namespace][span.Pid.UserPID]
	if !ok || info.removedAt != 0 || info.fileInfo != fi || len(info.otherKnownPids) == 0 {
		return false
	}

	// other known pids first element should be the highest visible PID
	return !pf.otelTracesPIDFilter.Marked(info.otherKnownPids[0])
}

func (pf *PIDsFilter) forEachLiveProcess(fn func(app.PID, *exec.FileInfo)) {
	for _, pids := range pf.current {
		for pid, info := range pids {
			if info.removedAt == 0 && len(info.otherKnownPids) != 0 && pid == info.otherKnownPids[0] {
				fn(pid, info.fileInfo)
			}
		}
	}
}

func (pf *PIDsFilter) ValidPID(userPID app.PID, ns uint32, pidType PIDType) bool {
	pf.mux.RLock()
	defer pf.mux.RUnlock()

	if ns, nsExists := pf.current[ns]; nsExists {
		if info, pidExists := ns[userPID]; pidExists {
			// any generation still draining keeps its tracer type valid, so its
			// last events are parsed; Filter then picks the generation by time
			for g := &info; g != nil; g = g.previous {
				if g.pidTypes&pidType != 0 {
					return true
				}
			}
		}
	}

	child, ok := pf.forked.Peek(forkedChildKey{ns: ns, pid: userPID})
	return ok && child.pidTypes&pidType != 0
}

// The generation of the process that was alive at the given instant, nil when
// there is none: the instant is after the last known process, or before the
// ones still kept
func generationAt(info *PIDInfo, at int64) *PIDInfo {
	for g := info; g != nil; g = g.previous {
		if g.removedAt != 0 && at > int64(g.removedAt) {
			return nil
		}
		if g.since == 0 || at > int64(g.since) {
			return g
		}
	}
	return nil
}

func (c *forkedChild) owns(span *request.Span) bool {
	if span.End <= int64(c.forkedAt) || c.execAt != 0 && span.End > int64(c.execAt) {
		return false
	}
	// a child discovery hasn't registered by then never will be
	return span.End-int64(c.forkedAt) <= int64(pidRemovalRetention)
}

func expired(info *PIDInfo, now time.Duration) bool {
	return info.removedAt != 0 && now-info.removedAt > pidRemovalRetention
}

func (pf *PIDsFilter) CurrentPIDs(t PIDType) map[uint32]map[app.PID]svc.Attrs {
	pf.mux.RLock()
	defer pf.mux.RUnlock()
	cp := map[uint32]map[app.PID]svc.Attrs{}

	for k, v := range pf.current {
		cVal := map[app.PID]svc.Attrs{}
		for kv, vv := range v {
			if vv.pidTypes&t != 0 && vv.removedAt == 0 {
				cVal[kv] = vv.fileInfo.UnsafeServiceAttrs()
			}
		}
		cp[k] = cVal
	}

	return cp
}

// ProcPIDs returns one pid per live process of type t: the pid OBI's /proc
// numbers it with, which is the one AllowPID received.
func (pf *PIDsFilter) ProcPIDs(t PIDType) []app.PID {
	pf.mux.RLock()
	defer pf.mux.RUnlock()

	var pids []app.PID
	for pid, types := range pf.procs {
		if types&t != 0 {
			pids = append(pids, pid)
		}
	}

	return pids
}

func (pf *PIDsFilter) normalizeTraceContext(span *request.Span) {
	if !span.TraceID.IsValid() {
		span.TraceID = idgen.RandomTraceID()
		span.TraceFlags = 1
	}
	if !span.SpanID.IsValid() {
		span.SpanID = idgen.RandomSpanID()
	}
}

// FilterInPlace returns a filter for batches that the caller owns. Unlike
// ServiceFilter.Filter, it can compact a batch in place instead of copying it.
func FilterInPlace(filter ServiceFilter) BatchFilterFunc[request.Span] {
	if pf, ok := filter.(*PIDsFilter); ok {
		return pf.filterInPlace
	}

	return filter.Filter
}

func (pf *PIDsFilter) filterInPlace(spans []request.Span) []request.Span {
	pf.mux.RLock()
	defer pf.mux.RUnlock()

	kept := 0
	for i := range spans {
		if !pf.admit(&spans[i]) {
			continue
		}
		if kept != i {
			spans[kept] = spans[i]
		}
		kept++
	}

	// don't keep what the leftover spans reference alive downstream
	clear(spans[kept:])

	pf.logFiltered(len(spans), kept)
	return spans[:kept]
}

// Filter decorates the allowed spans and returns them in a new slice.
func (pf *PIDsFilter) Filter(inputSpans []request.Span) []request.Span {
	pf.mux.RLock()
	defer pf.mux.RUnlock()
	// todo: adaptive presizing as a function of the historical percentage
	// of filtered spans
	outputSpans := make([]request.Span, 0, len(inputSpans))
	for i := range inputSpans {
		if pf.admit(&inputSpans[i]) {
			outputSpans = append(outputSpans, inputSpans[i])
		}
	}

	pf.logFiltered(len(inputSpans), len(outputSpans))
	return outputSpans
}

// admit decorates the span if its process is allowed. Callers must hold pf.mux.
func (pf *PIDsFilter) admit(span *request.Span) bool {
	fileInfo := pf.fileInfoFor(span)
	if fileInfo == nil {
		return false
	}
	if pf.ignoreOtel || pf.ignoreOtelSpan {
		setOTLPExportCheckEnv(fileInfo, span)
	}
	if pf.ignoreOtel {
		pf.checkIfExportsOTel(fileInfo, span, pf.defaultOtlpGRPCPort)
	}
	if pf.ignoreOtelSpan {
		pf.checkIfExportsOTelSpanMetrics(fileInfo, span, pf.defaultOtlpGRPCPort)
	}
	// Must use the unsafe version to avoid massive memory pressure here.
	span.Service = fileInfo.UnsafeServiceAttrs()
	pf.normalizeTraceContext(span)

	return true
}

func (pf *PIDsFilter) logFiltered(inLen, outLen int) {
	if outLen == inLen {
		return
	}

	pf.log.Debug("filtered spans from processes that did not match discovery",
		"function", "PIDsFilter.Filter", "inLen", inLen, "outLen", outLen,
		"pids", pf.current,
	)
}

func (pf *PIDsFilter) fileInfoFor(span *request.Span) *exec.FileInfo {
	// We first confirm that the current namespace seen by BPF is tracked by OBI.
	// If the namespace exist, we confirm that we are tracking the user PID that OBI
	// saw. We don't check for the host pid, because we can't be sure of the number
	// of container layers. The Host PID is always the outer most layer.
	if info, pidExists := pf.current[span.Pid.Namespace][span.Pid.UserPID]; pidExists {
		if gen := generationAt(&info, span.End); gen != nil {
			return gen.fileInfo
		}
	}

	child, ok := pf.forked.Peek(forkedChildKey{ns: span.Pid.Namespace, pid: span.Pid.UserPID})
	if ok && child.owns(span) {
		return child.fileInfo
	}
	return nil
}

func (pf *PIDsFilter) addPID(pid app.PID, nsid uint32, fi *exec.FileInfo, t PIDType) {
	ns, nsExists := pf.current[nsid]
	if !nsExists {
		ns = make(map[app.PID]PIDInfo)
		pf.current[nsid] = ns
	}

	allPids, err := readNamespacePIDs(pid)
	if err != nil {
		pf.log.Debug("Error looking up namespaced pids", "pid", pid, "error", err)
		return
	}

	pf.procs[pid] |= t

	for _, p := range allPids {
		// discovery takes over from the fork event
		pf.forked.Remove(forkedChildKey{ns: nsid, pid: p})
		pidInfo := ns[p]
		if pidInfo.removedAt != 0 {
			// a reused pid starts a new generation; the old one is kept, not
			// inherited, so its late spans still get its own attributes
			previous := pidInfo
			pidInfo = PIDInfo{previous: &previous, since: previous.removedAt}
		}
		pidInfo.fileInfo = fi
		pidInfo.pidTypes |= t
		pidInfo.otherKnownPids = allPids
		ns[p] = pidInfo
	}
	pf.updateOTelTracesPID(pid, fi)
}

func (pf *PIDsFilter) removePID(pid app.PID, nsid uint32) {
	delete(pf.procs, pid)
	// Filters that distinguish undiscovered PIDs must forget the classification.
	if filter, ok := pf.otelTracesPIDFilter.(interface{ Forget(app.PID) error }); ok {
		if err := filter.Forget(pid); err != nil {
			pf.log.Debug("removing the trace-exporting PID classification", "pid", pid, "error", err)
		}
	} else {
		pf.updateOTelTracesPID(pid, nil)
	}

	ns, nsExists := pf.current[nsid]
	if !nsExists {
		return
	}

	now := pidsFilterMonoNow()
	markAsRemoved := func(p app.PID) {
		if info, ok := ns[p]; ok && info.removedAt == 0 {
			info.removedAt = now
			ns[p] = info
		}
	}

	if pidInfo, pidExists := ns[pid]; pidExists {
		for _, otherPid := range pidInfo.otherKnownPids {
			markAsRemoved(otherPid)
		}
	}
	markAsRemoved(pid)

	pf.pruneExpired()
}

// AllowForkedChild files a forked child's spans under its parent until discovery registers it
func (pf *PIDsFilter) AllowForkedChild(child, parent request.PidInfo, at time.Duration) {
	pf.mux.Lock()
	defer pf.mux.Unlock()

	// grandchildren never pass the BPF filter, which only checks the parent
	parentInfo, ok := pf.current[parent.Namespace][parent.UserPID]
	if !ok {
		return
	}
	// discovery may have removed the parent, or given its pid to another process, since it forked
	forker := generationAt(&parentInfo, int64(at))
	if forker == nil {
		return
	}

	key := forkedChildKey{ns: child.Namespace, pid: child.UserPID}
	pf.forked.Add(key, forkedChild{fileInfo: forker.fileInfo, pidTypes: forker.pidTypes, forkedAt: at})
}

// EndForkedChild stops filing the child under its parent: after exec it runs another program
func (pf *PIDsFilter) EndForkedChild(child request.PidInfo, at time.Duration) {
	pf.mux.Lock()
	defer pf.mux.Unlock()

	key := forkedChildKey{ns: child.Namespace, pid: child.UserPID}
	forked, ok := pf.forked.Peek(key)
	if !ok || forked.execAt != 0 {
		return
	}
	forked.execAt = at
	pf.forked.Add(key, forked)
}

// RegisterProcessEventHandlers feeds fork and exec events to a filter that tracks forked children
func RegisterProcessEventHandlers(ctx *EBPFEventContext, filter ServiceFilter) {
	tracker, ok := filter.(ForkedProcessTracker)
	if !ok {
		return
	}

	handle := func(record *ringbuf.Record) error {
		return handleProcessEvent(record, tracker)
	}
	ctx.RegisterInternalEventHandler(EventTypeProcessFork, handle)
	ctx.RegisterInternalEventHandler(EventTypeProcessExec, handle)
}

func handleProcessEvent(record *ringbuf.Record, tracker ForkedProcessTracker) error {
	event, err := ReinterpretCast[ProcessEvent](record.RawSample)
	if err != nil {
		return err
	}

	pid := request.PidInfo{HostPID: app.PID(event.Pid.HostPid), UserPID: app.PID(event.Pid.UserPid), Namespace: event.Pid.Ns}
	at := time.Duration(event.Ts)
	if event.Type == EventTypeProcessFork {
		parent := request.PidInfo{HostPID: app.PID(event.Parent.HostPid), UserPID: app.PID(event.Parent.UserPid), Namespace: event.Parent.Ns}
		tracker.AllowForkedChild(pid, parent, at)
	} else {
		tracker.EndForkedChild(pid, at)
	}

	return nil
}

// callers must hold the write lock
func (pf *PIDsFilter) pruneExpired() {
	now := pidsFilterMonoNow()
	for nsid, ns := range pf.current {
		for pid, info := range ns {
			if expired(&info, now) {
				delete(ns, pid)
				continue
			}
			// older generations were removed earlier: cut the chain at the first expired one
			for g := &info; g.previous != nil; g = g.previous {
				if expired(g.previous, now) {
					g.previous = nil
					break
				}
			}
			ns[pid] = info
		}
		if len(ns) == 0 {
			delete(pf.current, nsid)
		}
	}
}

// IdentityPidsFilter is a PIDsFilter that does not filter anything. It is feasible
// for concrete cases like GPU tracer
type IdentityPidsFilter struct{}

func (pf *IdentityPidsFilter) AllowPID(_ app.PID, _ uint32, _ *exec.FileInfo, _ PIDType) {}

func (pf *IdentityPidsFilter) BlockPID(_ app.PID, _ uint32) {}

func (pf *IdentityPidsFilter) ValidPID(_ app.PID, _ uint32, _ PIDType) bool {
	return true
}

func (pf *IdentityPidsFilter) CurrentPIDs(_ PIDType) map[uint32]map[app.PID]svc.Attrs {
	return nil
}

func (pf *IdentityPidsFilter) ProcPIDs(_ PIDType) []app.PID {
	return nil
}

func (pf *IdentityPidsFilter) Filter(inputSpans []request.Span) []request.Span {
	return inputSpans
}

// The OTLP export port fallback (gRPC only) reads the process env from span.Service,
// which Filter assigns only after the export checks.
func setOTLPExportCheckEnv(fi *exec.FileInfo, span *request.Span) {
	if span.Type != request.EventTypeGRPCClient {
		return
	}
	span.Service.EnvVars = fi.UnsafeServiceAttrs().EnvVars
}

func (pf *PIDsFilter) checkIfExportsOTel(fi *exec.FileInfo, span *request.Span, defaultOtlpGRPCPort int) {
	if span.IsExportMetricsSpan(defaultOtlpGRPCPort) && fi.EnsureExportsOTelMetrics() {
		pf.reportAvoidedService(fi, "metrics")
	} else if span.IsExportTracesSpan(defaultOtlpGRPCPort) {
		detected := fi.EnsureExportsOTelTraces()
		if detected {
			pf.reportAvoidedService(fi, "traces")
		}
		pf.syncOTelTracesPIDs(span, fi, detected)
	}
}

func (pf *PIDsFilter) checkIfExportsOTelSpanMetrics(fi *exec.FileInfo, span *request.Span, defaultOtlpGRPCPort int) {
	if span.IsExportTracesSpan(defaultOtlpGRPCPort) && fi.EnsureExportsOTelMetricsSpan() {
		pf.reportAvoidedService(fi, "metrics_span")
	}
}

func (pf *PIDsFilter) reportAvoidedService(fi *exec.FileInfo, telemetryType string) {
	if pf.metrics == nil || imetrics.IsBuiltinNoopReporter(pf.metrics) {
		return
	}

	snap := fi.ServiceAttrs()
	serviceName := snap.UID.Name
	serviceNamespace := snap.UID.Namespace
	serviceInstance := snap.UID.Instance

	switch telemetryType {
	case "metrics", "metrics_span":
		pf.metrics.AvoidInstrumentationMetrics(serviceName, serviceNamespace, serviceInstance)
	case "traces":
		pf.metrics.AvoidInstrumentationTraces(serviceName, serviceNamespace, serviceInstance)
	}
}
