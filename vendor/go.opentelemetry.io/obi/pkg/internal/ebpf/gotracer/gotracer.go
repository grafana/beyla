// Copyright The OpenTelemetry Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/procfs"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -target $BPF_TARGETS -type go_exception_payload_t Bpf ../../../../bpf/gotracer/gotracer.c -- -I../../../../bpf

type runtimeMetricTargetKey struct {
	pid app.PID
	ns  uint32
}

type executableIdentity = BpfGoExecutableKeyT

// Linux's internal dev_t reserves its lower 20 bits for the minor number.
const linuxMinorDeviceBits = 20

var goH2WriteFailStepForTest uint8

func kernelDeviceNumber(dev uint64) uint64 {
	return uint64(unix.Major(dev))<<linuxMinorDeviceBits | uint64(unix.Minor(dev))
}

func goOffsetsMapKey(fileInfo *exec.FileInfo) executableIdentity {
	return executableIdentity{
		Dev: kernelDeviceNumber(fileInfo.Dev()),
		Ino: fileInfo.Ino(),
	}
}

type goAutoSDKTargetState struct {
	generation         uint64
	needsRotation      bool
	cleanupGenerations []uint64
	dev                uint64
	ino                uint64
	startTime          uint64
	activated          bool
	embeddedActivated  bool
}

type goAutoSDKActivationLinkKey struct {
	pid        app.PID
	generation uint64
	sdk        uint8
}

type goAutoSDKActivationProbe struct {
	program *ebpf.Program
	offset  uint64
	offsets []uint64
}

type goAutoSDKExecutableKey struct {
	dev uint64
	ino uint64
	sdk uint8
}

func normalizeDeviceID[T ~int32 | ~uint64](dev T) uint64 {
	return uint64(dev)
}

type goAutoSDKActivationLink struct {
	executable goAutoSDKExecutableKey
	link       *onceCloser
}

type onceCloser struct {
	closer io.Closer
	once   sync.Once
	err    error
}

func (c *onceCloser) Close() error {
	c.once.Do(func() {
		if c.closer != nil {
			c.err = c.closer.Close()
		}
	})
	return c.err
}

type goAutoSDKActivationEvent struct {
	Type       uint8
	SDK        uint8
	Pad        [2]uint8
	Pid        uint32
	Generation uint64
}

const missingGoOffset = ^uint64(0)

const goAutoSDKActivationMaxAttempts = 3

const (
	goExternalSDK uint8 = iota
	goEmbeddedSDK
	goSDKCount
)

// Mirrors go_runtime_metric_valid_t in bpf/gotracer/maps/runtime.h. Scalar
// bits also mirror the raw snapshot masks in pkg/runtimemetrics/reader.go.
const (
	goRuntimeMetricGCCyclesMask                  uint64 = 1 << 0
	goRuntimeMetricMemoryLimitMask               uint64 = 1 << 1
	goRuntimeMetricProcessorLimitMask            uint64 = 1 << 2
	goRuntimeMetricGOGCMask                      uint64 = 1 << 3
	goRuntimeMetricCPUTimeMask                   uint64 = 1 << 4
	goRuntimeMetricMemoryUsedMask                uint64 = 1 << 5
	goRuntimeMetricMemoryAllocsMask              uint64 = 1 << 6
	goRuntimeMetricGCPauseHistogramMask          uint64 = 1 << 7
	goRuntimeMetricScheduleDurationHistogramMask uint64 = 1 << 8
	goRuntimeMetricGoroutineCountMask            uint64 = 1 << 9
	goRuntimeMetricMemoryGCGoalMask              uint64 = 1 << 10
)

type goRuntimeGCGoalSource uint32

const (
	goRuntimeGCGoalSourceNone goRuntimeGCGoalSource = iota
	goRuntimeGCGoalSourceHeapGoalField
	goRuntimeGCGoalSourcePaceScavengerArgument
)

const goRuntimeMetricBaseMask = goRuntimeMetricGCCyclesMask | goRuntimeMetricGOGCMask

const goRuntimeMetricHeapSnapshotMask = goRuntimeMetricMemoryUsedMask |
	goRuntimeMetricMemoryAllocsMask

const goRuntimeMetricHistogramMask = goRuntimeMetricGCPauseHistogramMask |
	goRuntimeMetricScheduleDurationHistogramMask

const (
	goRuntimeHistogramMaxBuckets uint64 = 160
	goRuntimeHistogramBucketSize uint64 = 8
)

var goChannelOffsetFields = [...]goexec.GoOffset{
	goexec.HchanQcountPos,
	goexec.HchanDataqsizPos,
	goexec.HchanSendxPos,
	goexec.HchanRecvxPos,
}

var goHTTPClientRequestOffsetFields = [...]goexec.GoOffset{
	goexec.ReqHeaderPtrPos,
}

var goAutoSDKSpanContextOffsetFields = [...]goexec.GoOffset{
	goexec.SpanContextTraceIDPos,
	goexec.SpanContextSpanIDPos,
	goexec.SpanContextTraceFlagsPos,
	goexec.AutoSDKSpanContextPos,
	goexec.AutoSDKActivationSupported,
	goexec.EmbeddedSDKSpanContextPos,
	goexec.EmbeddedSDKActivationSupported,
}

var goGRPCBufWriterOffsetFields = [...]goexec.GoOffset{
	goexec.GrpcTransportBufWriterBufPos,
	goexec.GrpcTransportBufWriterBufHandlePos,
	goexec.GrpcTransportBufWriterOffsetPos,
	goexec.GrpcTransportBufWriterConnPos,
}

var goRuntimeMetricOffsetFields = [...]goexec.GoOffset{
	goexec.RuntimeMemstatsNumGCPos,
	goexec.RuntimeGCControllerMemoryLimitPos,
	goexec.RuntimeGCControllerGCPercentPos,
	goexec.RuntimeWorkCPUStatsPos,
	goexec.RuntimeCPUStatsGCAssistTimePos,
	goexec.RuntimeCPUStatsGCDedicatedTimePos,
	goexec.RuntimeCPUStatsGCIdleTimePos,
	goexec.RuntimeCPUStatsGCPauseTimePos,
	goexec.RuntimeCPUStatsScavengeAssistTimePos,
	goexec.RuntimeCPUStatsScavengeBgTimePos,
	goexec.RuntimeCPUStatsIdleTimePos,
	goexec.RuntimeCPUStatsUserTimePos,
	goexec.RuntimeMemstatsHeapStatsPos,
	goexec.RuntimeMemstatsStacksSysPos,
	goexec.RuntimeMemstatsMspanSysPos,
	goexec.RuntimeMemstatsMcacheSysPos,
	goexec.RuntimeMemstatsBuckhashSysPos,
	goexec.RuntimeMemstatsGCMiscSysPos,
	goexec.RuntimeMemstatsOtherSysPos,
	goexec.RuntimeConsistentHeapStatsStatsPos,
	goexec.RuntimeHeapStatsDeltaCommittedPos,
	goexec.RuntimeHeapStatsDeltaInStacksPos,
	goexec.RuntimeHeapStatsDeltaLargeAllocPos,
	goexec.RuntimeHeapStatsDeltaLargeAllocCountPos,
	goexec.RuntimeHeapStatsDeltaSmallAllocCountPos,
	goexec.RuntimeHeapStatsDeltaSmallFreeCountPos,
	goexec.RuntimeSchedNgSysPos,
	goexec.RuntimeSchedGFreeStackPos,
	goexec.RuntimeSchedGFreeNoStackPos,
	goexec.RuntimePFreeGPos,
	goexec.RuntimeGListSizePos,
	goexec.RuntimeGCControllerHeapGoalPos,
	goexec.RuntimeSchedTimeToRunPos,
	goexec.RuntimeSchedSTWTotalTimeGCPos,
	goexec.RuntimeTimeHistogramUnderflowPos,
	goexec.RuntimeTimeHistogramOverflowPos,
}

var goRuntimeCPUTimeOffsetFields = [...]goexec.GoOffset{
	goexec.RuntimeWorkCPUStatsPos,
	goexec.RuntimeCPUStatsGCAssistTimePos,
	goexec.RuntimeCPUStatsGCDedicatedTimePos,
	goexec.RuntimeCPUStatsGCIdleTimePos,
	goexec.RuntimeCPUStatsGCPauseTimePos,
	goexec.RuntimeCPUStatsScavengeAssistTimePos,
	goexec.RuntimeCPUStatsScavengeBgTimePos,
	goexec.RuntimeCPUStatsIdleTimePos,
	goexec.RuntimeCPUStatsUserTimePos,
}

var goRuntimeMemoryOffsetFields = [...]goexec.GoOffset{
	goexec.RuntimeMemstatsHeapStatsPos,
	goexec.RuntimeMemstatsStacksSysPos,
	goexec.RuntimeMemstatsMspanSysPos,
	goexec.RuntimeMemstatsMcacheSysPos,
	goexec.RuntimeMemstatsBuckhashSysPos,
	goexec.RuntimeMemstatsGCMiscSysPos,
	goexec.RuntimeMemstatsOtherSysPos,
	goexec.RuntimeConsistentHeapStatsStatsPos,
	goexec.RuntimeHeapStatsDeltaCommittedPos,
	goexec.RuntimeHeapStatsDeltaInStacksPos,
	goexec.RuntimeHeapStatsDeltaLargeAllocPos,
	goexec.RuntimeHeapStatsDeltaLargeAllocCountPos,
	goexec.RuntimeHeapStatsDeltaSmallAllocCountPos,
	goexec.RuntimeHeapStatsDeltaSmallFreeCountPos,
}

var goRuntimeGoroutineCountCommonOffsetFields = [...]goexec.GoOffset{
	goexec.RuntimeSchedGFreeStackPos,
	goexec.RuntimeSchedGFreeNoStackPos,
	goexec.RuntimePFreeGPos,
	goexec.RuntimeGListSizePos,
}

var goRuntimeMetricOffsetGroups = [...]struct {
	mask   uint64
	fields []goexec.GoOffset
}{
	{goRuntimeMetricGCCyclesMask, []goexec.GoOffset{goexec.RuntimeMemstatsNumGCPos}},
	{goRuntimeMetricMemoryLimitMask, []goexec.GoOffset{goexec.RuntimeGCControllerMemoryLimitPos}},
	{goRuntimeMetricGOGCMask, []goexec.GoOffset{goexec.RuntimeGCControllerGCPercentPos}},
	{goRuntimeMetricCPUTimeMask, goRuntimeCPUTimeOffsetFields[:]},
	{goRuntimeMetricMemoryUsedMask | goRuntimeMetricMemoryAllocsMask, goRuntimeMemoryOffsetFields[:]},
	{goRuntimeMetricGCPauseHistogramMask, []goexec.GoOffset{
		goexec.RuntimeSchedSTWTotalTimeGCPos,
		goexec.RuntimeTimeHistogramUnderflowPos,
		goexec.RuntimeTimeHistogramOverflowPos,
	}},
	{goRuntimeMetricScheduleDurationHistogramMask, []goexec.GoOffset{
		goexec.RuntimeSchedTimeToRunPos,
		goexec.RuntimeTimeHistogramUnderflowPos,
		goexec.RuntimeTimeHistogramOverflowPos,
	}},
}

var supportsContextPropagationWithProbe = ebpfcommon.SupportsContextPropagationWithProbe

type Tracer struct {
	log                               *slog.Logger
	pidsFilter                        ebpfcommon.ServiceFilter
	cfg                               *config.EBPFTracer
	shutdownTimeout                   time.Duration
	tracesSampler                     *services.SamplerConfig
	metrics                           imetrics.Reporter
	bpfObjects                        BpfObjects
	closers                           []io.Closer
	disabledRouteHarvesting           bool
	supportsBPFLoop                   bool
	traceCtxMapEnabled                bool
	runtimeMetricsEnabled             bool
	traceOutputEnabled                bool
	runtimeMetricTargetKeys           map[runtimeMetricTargetKey]BpfPidInfoT
	pidSamplers                       ebpfcommon.PIDSamplers
	goChannelOffsetsByExecutable      map[executableIdentity]bool
	goRuntimeMetricMaskByExecutable   map[executableIdentity]uint64
	goRuntimeGCGoalSourceByExecutable map[executableIdentity]goRuntimeGCGoalSource
	currentBinary                     executableIdentity
	goAutoSDKActivationByExecutable   map[executableIdentity]bool
	embeddedSDKActivationByExecutable map[executableIdentity]bool
	goOffsetsMu                       sync.Mutex
	staleGoOffsets                    map[executableIdentity]struct{}
	goOffsetsMap                      mapKeyPutDeleter
	goRuntimeMetricTargetMap          mapKeyPutDeleter
	goAutoSDKTargetsMu                sync.Mutex
	goAutoSDKTargets                  map[app.PID]goAutoSDKTargetState
	goAutoSDKActivationProbes         map[goAutoSDKExecutableKey]goAutoSDKActivationProbe
	goAutoSDKActivationLinks          map[goAutoSDKActivationLinkKey]goAutoSDKActivationLink
	goAutoSDKTargetGeneration         uint64
	goAutoSDKTargetMap                mapKeyPutDeleter
	goAutoSDKAttemptMap               mapKeyDeleter
	attachGoAutoSDKProbe              func(goAutoSDKActivationProbe, app.PID, uint64, uint64, uint64) (io.Closer, error)
	goAutoSDKProcessStartTime         func(app.PID) (uint64, error)
	exceptionsEnabled                 bool
	rustEnabled                       bool
	exceptionsMu                      sync.Mutex
	exceptionProbes                   map[executableIdentity][]ebpfcommon.GoProbe
	exceptionProcesses                map[app.PID]goExceptionProcess
	attachGoExceptionProbe            func(app.PID, executableIdentity, *ebpfcommon.ProbeDesc) ([]io.Closer, error)
}

func New(
	pidFilter ebpfcommon.ServiceFilter,
	cfg *obi.Config,
	metrics imetrics.Reporter,
	externalSpanExport bool,
) *Tracer {
	log := slog.With("component", "go.Tracer")

	disabledRouteHarvesting := slices.Contains(cfg.Discovery.DisabledRouteHarvesters, services.RouteHarvesterLanguageGo)

	return &Tracer{
		log:                               log,
		pidsFilter:                        pidFilter,
		cfg:                               &cfg.EBPF,
		shutdownTimeout:                   cfg.ShutdownTimeout,
		tracesSampler:                     &cfg.Traces.SamplerConfig,
		metrics:                           metrics,
		disabledRouteHarvesting:           disabledRouteHarvesting,
		supportsBPFLoop:                   ebpfcommon.SupportsEBPFLoops(log, cfg.EBPF.OverrideBPFLoopEnabled),
		traceCtxMapEnabled:                cfg.PopulateTraceContext(),
		runtimeMetricsEnabled:             cfg.AppRuntimeMetricsEnabled(),
		traceOutputEnabled:                externalSpanExport || cfg.Traces.Enabled() || cfg.TracePrinter.Enabled(),
		runtimeMetricTargetKeys:           map[runtimeMetricTargetKey]BpfPidInfoT{},
		goChannelOffsetsByExecutable:      map[executableIdentity]bool{},
		goRuntimeMetricMaskByExecutable:   map[executableIdentity]uint64{},
		goRuntimeGCGoalSourceByExecutable: map[executableIdentity]goRuntimeGCGoalSource{},
		goAutoSDKActivationByExecutable:   map[executableIdentity]bool{},
		goAutoSDKTargets:                  map[app.PID]goAutoSDKTargetState{},
		goAutoSDKActivationProbes:         map[goAutoSDKExecutableKey]goAutoSDKActivationProbe{},
		goAutoSDKActivationLinks:          map[goAutoSDKActivationLinkKey]goAutoSDKActivationLink{},
		attachGoAutoSDKProbe:              attachGoAutoSDKActivationProbe,
		goAutoSDKProcessStartTime:         readGoAutoSDKProcessStartTime,
		exceptionsEnabled:                 cfg.ExceptionsEnabled() && cfg.Logs.Enabled(),
		rustEnabled:                       cfg.Rust.Enabled,
		exceptionProbes:                   map[executableIdentity][]ebpfcommon.GoProbe{},
		exceptionProcesses:                map[app.PID]goExceptionProcess{},
		attachGoExceptionProbe:            attachGoExceptionProbe,
	}
}

func (p *Tracer) AllowPID(pid app.PID, ns uint32, fi *exec.FileInfo) {
	p.goAutoSDKTargetsMu.Lock()
	p.pidsFilter.AllowPID(pid, ns, fi, ebpfcommon.PIDTypeGo)
	if p.pidsFilter.ValidPID(pid, ns, ebpfcommon.PIDTypeGo) {
		ino := uint64(0)
		dev := uint64(0)
		if fi != nil {
			ino = fi.Ino()
			dev = fi.Dev()
		}
		startTime := uint64(0)
		var identityErr error
		if p.goAutoSDKProcessStartTime != nil {
			startTime, identityErr = p.goAutoSDKProcessStartTime(pid)
			if identityErr == nil && startTime == 0 {
				identityErr = errors.New("target process start time is unavailable")
			}
			if identityErr != nil && p.log != nil {
				p.log.Debug("reading Go Auto SDK target identity failed",
					"pid", pid, "error", identityErr)
			}
		} else {
			identityErr = errors.New("target process identity reader is unavailable")
		}
		state := p.goAutoSDKTargets[pid]
		processChanged := startTime != 0 &&
			(state.startTime == 0 || state.startTime != startTime)
		if state.generation != 0 && (state.dev != dev || state.ino != ino || processChanged) {
			p.disableGoAutoSDKTarget(pid)
			p.closeGoAutoSDKActivationLinksLocked(func(key goAutoSDKActivationLinkKey, _ goAutoSDKActivationLink) bool {
				return key.pid == pid
			})
		}
		generation, err := p.enableGoAutoSDKTarget(pid, dev, ino, startTime)
		if err == nil && identityErr != nil {
			err = identityErr
		}
		if err == nil {
			err = p.ensureGoAutoSDKActivationLinkLocked(pid, ino, generation)
		}
		if err != nil && p.log != nil {
			p.log.Warn("attaching process-scoped Go Auto SDK activation probe failed",
				"pid", pid, "generation", generation, "error", err)
		}
	}
	p.goAutoSDKTargetsMu.Unlock()

	p.registerRuntimeMetricTarget(pid, ns, fi)
	p.writePIDSampler(pid, ns, fi)
	p.registerExceptionPID(pid, fi)
}

func (p *Tracer) writePIDSampler(pid app.PID, ns uint32, fi *exec.FileInfo) {
	if p.bpfObjects.PidSamplers == nil || fi == nil {
		return
	}

	err := p.pidSamplers.Write(p.bpfObjects.PidSamplers, pid, ns, fi.ServiceAttrs().SamplerConfig, p.tracesSampler)
	if err != nil {
		p.log.Error("setting the process sampler in eBPF", "pid", pid, "error", err)
	}
}

func (p *Tracer) UpdatePIDSampler(pid app.PID, ns uint32, fi *exec.FileInfo) {
	p.writePIDSampler(pid, ns, fi)
}

func (p *Tracer) BlockPID(pid app.PID, ns uint32) {
	p.goAutoSDKTargetsMu.Lock()
	p.disableGoAutoSDKTarget(pid)
	p.closeGoAutoSDKActivationLinksLocked(func(key goAutoSDKActivationLinkKey, _ goAutoSDKActivationLink) bool {
		return key.pid == pid
	})
	p.pidsFilter.BlockPID(pid, ns)
	p.goAutoSDKTargetsMu.Unlock()

	p.deleteRuntimeMetricTarget(pid, ns)
	p.unregisterExceptionPID(pid)

	if p.bpfObjects.PidSamplers != nil {
		if err := p.pidSamplers.Delete(p.bpfObjects.PidSamplers, pid); err != nil {
			p.log.Error("removing the process sampler from eBPF", "pid", pid, "error", err)
		}
	}
}

func (p *Tracer) supportsContextPropagation() bool {
	return !ebpfcommon.IntegrityModeOverride && supportsContextPropagationWithProbe(p.log)
}

func (p *Tracer) headerPropagationEnabled() bool {
	return p != nil && p.cfg != nil && p.cfg.ContextPropagation.HasHeaders() &&
		p.supportsContextPropagation()
}

func (p *Tracer) LoadSpecs() ([]*ebpfcommon.SpecBundle, error) {
	if !p.supportsContextPropagation() {
		p.log.Info("Kernel in lockdown mode or missing CAP_SYS_ADMIN.")
	}

	if p.cfg.TrackRequestHeaders ||
		p.cfg.ContextPropagation.IsEnabled() {
		p.log.Info("Enabling trace information parsing", "bpf_loop_enabled", ebpfcommon.SupportsEBPFLoops(p.log, p.cfg.OverrideBPFLoopEnabled))
	}

	spec, err := LoadBpf()
	if err != nil {
		return nil, err
	}

	ebpfcommon.FixupSpec(spec, p.cfg.OverrideBPFLoopEnabled)
	if !ebpfcommon.SupportsJavaHTTP1ReservationCleanup() {
		ebpfcommon.DisableJavaHTTP1Atomics(spec)
	}
	p.privateExceptionEvents(spec)
	if !p.exceptionsEnabled {
		ebpfcommon.ShrinkPythonExceptionMaps(spec)
	}
	if !p.rustEnabled {
		ebpfcommon.ShrinkRustMaps(spec)
	}

	return []*ebpfcommon.SpecBundle{{
		Spec:      spec,
		Objects:   &p.bpfObjects,
		Constants: p.constants(ebpfconvenience.ScaledMaxEntries(spec.Maps[BpfMapEvents], p.cfg.MapsConfig.GlobalScaleFactor)),
	}}, nil
}

func (p *Tracer) constants(eventsRingBufSize uint32) map[string]any {
	blackBoxCP := uint32(0)
	if p.cfg.DisableBlackBoxCP {
		blackBoxCP = uint32(1)
	}

	m := map[string]any{
		"g_bpf_debug":                    p.cfg.BpfDebug,
		"g_bpf_header_propagation":       p.cfg.ContextPropagation.HasHeaders(),
		"g_bpf_probe_write_user_enabled": p.supportsContextPropagation(),
		"g_go_h2_write_fail_step":        goH2WriteFailStepForTest,
		"wakeup_data_bytes":              ebpfcommon.WakeupDataBytes(p.cfg.WakeupLen, unsafe.Sizeof(ebpfcommon.HTTPRequestTrace{}), eventsRingBufSize),
		"ringbuf_metrics_enabled":        p.metrics != nil && !imetrics.IsBuiltinNoopReporter(p.metrics) && p.metrics.BpfInternalMetricsScrapeInterval() > 0,
		"disable_black_box_cp":           blackBoxCP,
		"attr_type_invalid":              uint64(attribute.INVALID),
		"attr_type_bool":                 uint64(attribute.BOOL),
		"attr_type_int64":                uint64(attribute.INT64),
		"attr_type_float64":              uint64(attribute.FLOAT64),
		"attr_type_string":               uint64(attribute.STRING),
		"attr_type_boolslice":            uint64(attribute.BOOLSLICE),
		"attr_type_int64slice":           uint64(attribute.INT64SLICE),
		"attr_type_float64slice":         uint64(attribute.FLOAT64SLICE),
		"attr_type_stringslice":          uint64(attribute.STRINGSLICE),
		"g_bpf_traceparent_enabled":      true,
		"g_bpf_loop_enabled":             p.supportsBPFLoop,
		"g_traces_ctx_v1_enabled":        p.traceCtxMapEnabled,
		"g_exceptions_enabled":           p.exceptionsEnabled,
	}

	if p.cfg.TrackRequestHeaders ||
		p.cfg.ContextPropagation.IsEnabled() {
		m["capture_header_buffer"] = int32(1)
	} else {
		m["capture_header_buffer"] = int32(0)
	}

	if p.cfg.HighRequestVolume {
		m["high_request_volume"] = uint32(1)
	} else {
		m["high_request_volume"] = uint32(0)
	}

	m["http_max_captured_bytes"] = p.cfg.BufferSizes.HTTP
	m["tcp_max_captured_bytes"] = p.cfg.BufferSizes.TCP
	m["mysql_max_captured_bytes"] = p.cfg.BufferSizes.MySQL
	m["kafka_max_captured_bytes"] = p.cfg.BufferSizes.Kafka
	m["postgres_max_captured_bytes"] = p.cfg.BufferSizes.Postgres
	m["max_transaction_time"] = uint64(p.cfg.MaxTransactionTime.Nanoseconds())
	// pid_samplers is keyed by the pid OBI's /proc numbers a process with
	maps.Copy(m, ebpfcommon.PIDFilterConstants())

	return m
}

func (p *Tracer) RegisterOffsets(fileInfo *exec.FileInfo, offsets *goexec.Offsets) {
	p.recordGoChannelOffsetAvailability(fileInfo, offsets)

	offTable := BpfOffTableT{}
	initMissingGoOffsets(&offTable, goChannelOffsetFields[:])
	initMissingGoOffsets(&offTable, goHTTPClientRequestOffsetFields[:])
	initMissingGoOffsets(&offTable, goAutoSDKSpanContextOffsetFields[:])
	initMissingGoOffsets(&offTable, goGRPCBufWriterOffsetFields[:])
	setEchoOffsets(&offTable, offsets)
	initMissingGoOffsets(&offTable, []goexec.GoOffset{
		goexec.ReqProtoMajorPos,
		goexec.ReqProtoMinorPos,
		goexec.RespProtoMajorPos,
		goexec.RespProtoMinorPos,
	})
	offTable.Table[goexec.FramerPadLengthStackPos] = missingGoOffset
	offTable.Table[goexec.FramerPadLengthStackVendoredPos] = missingGoOffset
	// Set the field offsets and the logLevel for the Go BPF program in a map
	for _, field := range []goexec.GoOffset{
		goexec.ConnFdPos,
		goexec.FdLaddrPos,
		goexec.FdRaddrPos,
		goexec.TCPAddrPortPtrPos,
		goexec.TCPAddrIPPtrPos,
		// http
		goexec.URLPtrPos,
		goexec.PathPtrPos,
		goexec.RawQueryPtrPos,
		goexec.HostPtrPos,
		goexec.SchemePtrPos,
		goexec.MethodPtrPos,
		goexec.StatusCodePtrPos,
		goexec.ResponseLengthPtrPos,
		goexec.ContentLengthPtrPos,
		goexec.ReqHeaderPtrPos,
		goexec.ReqProtoMajorPos,
		goexec.ReqProtoMinorPos,
		goexec.RespProtoMajorPos,
		goexec.RespProtoMinorPos,
		goexec.IoWriterBufPtrPos,
		goexec.IoWriterNPos,
		goexec.IoWriterWrPos,
		goexec.CcNextStreamIDPos,
		goexec.CcNextStreamIDVendoredPos,
		goexec.CcFramerPos,
		goexec.CcFramerVendoredPos,
		goexec.FramerWPos,
		goexec.PcConnPos,
		goexec.PcTLSPos,
		goexec.NetConnPos,
		goexec.CcTconnPos,
		goexec.CcTconnVendoredPos,
		goexec.CcTLSPos,
		goexec.CcTLSVendoredPos,
		goexec.ScConnPos,
		goexec.ScConnInternalPos,
		goexec.CRwcPos,
		goexec.CTlsPos,
		goexec.TextReaderRPos,
		goexec.BufReaderBufPos,
		goexec.BufReaderWPos,
		goexec.BufReaderRPos,
		// grpc
		goexec.GrpcStreamStPtrPos,
		goexec.GrpcStreamMethodPtrPos,
		goexec.GrpcStatusSPos,
		goexec.GrpcStatusCodePtrPos,
		goexec.MetaHeadersFrameFieldsPtrPos,
		goexec.ValueContextValPtrPos,
		goexec.GrpcStConnPos,
		goexec.GrpcTConnPos,
		goexec.GrpcTSchemePos,
		goexec.GrpcTransportStreamIDPos,
		goexec.GrpcTransportBufWriterBufPos,
		goexec.GrpcTransportBufWriterBufHandlePos,
		goexec.GrpcTransportBufWriterOffsetPos,
		goexec.GrpcTransportBufWriterConnPos,
		// redis
		goexec.RedisConnBwPos,
		// kafka go
		goexec.KafkaGoWriterTopicPos,
		goexec.KafkaGoProtocolConnPos,
		goexec.KafkaGoReaderTopicPos,
		// kafka sarama
		goexec.SaramaBrokerCorrIDPos,
		goexec.SaramaResponseCorrIDPos,
		goexec.SaramaBrokerConnPos,
		goexec.SaramaBufconnConnPos,
		// grpc versioning
		goexec.GrpcOneSixZero,
		goexec.GrpcOneSixNine,
		goexec.GrpcOneSevenSeven,
		// HTTP2 versioning
		goexec.HTTP2ZeroFortyFive,
		// grpc
		goexec.GrpcServerStreamStream,
		goexec.GrpcServerStreamStPtr,
		goexec.GrpcClientStreamStream,
		// go manual spans
		goexec.GoTracerDelegatePos,
		// go runtime channels
		goexec.HchanQcountPos,
		goexec.HchanDataqsizPos,
		goexec.HchanSendxPos,
		goexec.HchanRecvxPos,
		// go jsonrpc
		goexec.GoJsonrpcRequestHeaderServiceMethodPos,
		// go mongodb
		goexec.MongoConnNamePos,
		goexec.MongoOpNamePos,
		goexec.MongoOpDBPos,
		goexec.MongoOneThirteenOne,
		goexec.MongoTopologyConnectionPos,
		goexec.MongoConnectionAddrPos,
		goexec.MongoMnetDescriberPos,
		// database/sql stdlib
		goexec.DriverConnCiPos,
		// lib/pq driver
		goexec.PqConnCfgPos,
		goexec.PqConfigHostPos,
		goexec.PqOneElevenZero,
		// mysql driver
		goexec.MySQLConnCfgPos,
		goexec.MySQLConfigAddrPos,
		// pgx driver
		goexec.PgxConnConfigPos,
		goexec.PgxConfigHostPos,
		goexec.MuxTemplatePos,
		goexec.GinFullpathPos,
		goexec.RestfulRoutePathPos,
	} {
		if val, ok := offsets.Field[field].(uint64); ok {
			offTable.Table[field] = val
		}
	}
	setFramerPaddingOffset(
		&offTable,
		offsets,
		"golang.org/x/net/http2.(*Framer).WriteHeaders",
		goexec.FramerPadLengthStackPos,
	)
	setFramerPaddingOffset(
		&offTable,
		offsets,
		"net/http.(*http2Framer).WriteHeaders",
		goexec.FramerPadLengthStackVendoredPos,
	)
	setFramerPaddingOffset(
		&offTable,
		offsets,
		"net/http/internal/http2.(*Framer).WriteHeaders",
		goexec.FramerPadLengthStackVendoredPos,
	)
	setGoAutoSDKSpanContextOffsets(&offTable, offsets)
	for _, field := range goRuntimeMetricOffsetFields {
		if val, ok := offsets.Field[field].(uint64); ok {
			offTable.Table[field] = val
		}
	}

	for _, iType := range []struct {
		symbol string
		field  goexec.GoOffset
	}{
		{
			symbol: "go.opentelemetry.io/otel/trace.attributeOption",
			field:  goexec.GoTracerAttributeOptOffset,
		},
		{
			symbol: "*errors.errorString",
			field:  goexec.GoErrorStringOffset,
		},
		{
			symbol: "*github.com/go-sql-driver/mysql.mysqlConn",
			field:  goexec.MySQLConnTypeOffset,
		},
		{
			symbol: "*github.com/lib/pq.conn",
			field:  goexec.PqConnTypeOffset,
		},
		{
			symbol: "*go.mongodb.org/mongo-driver/x/mongo/driver/topology.Connection",
			field:  goexec.MongoV1TopologyConnectionTypeAddress,
		},
		{
			symbol: "*go.mongodb.org/mongo-driver/v2/x/mongo/driver/topology.Connection",
			field:  goexec.MongoV2TopologyConnectionTypeAddress,
		},
		{
			symbol: "*google.golang.org/grpc/internal/credentials.syscallConn",
			field:  goexec.GrpcSyscallConnTypeAddress,
		},
		{
			symbol: "*crypto/tls.Conn",
			field:  goexec.TLSConnTypeAddress,
		},
		{
			symbol: "*net.TCPConn",
			field:  goexec.TCPConnTypeAddress,
		},
	} {
		if address, ok := offsets.ITypes[iType.symbol]; ok {
			offTable.Table[iType.field] = address
		}
	}

	ino := fileInfo.Ino()
	identity := goOffsetsMapKey(fileInfo)
	if err := p.putGoOffsets(identity, offTable); err != nil {
		p.log.Error("setting Go offsets map failed",
			"pid", fileInfo.Pid(),
			"ino", ino,
			"error", err)
		p.clearExecutableState(identity)
		p.deleteRuntimeMetricTarget(fileInfo.Pid(), fileInfo.Ns())
		return
	}
	p.recordGoAutoSDKActivationSupport(fileInfo, offsets)
	p.recordGoRuntimeMetricAvailability(fileInfo, offsets)
	if hasBaseGoRuntimeMetrics(p.goRuntimeMetricMaskByExecutable[identity]) {
		p.registerRuntimeMetricTarget(fileInfo.Pid(), fileInfo.Ns(), fileInfo)
	} else {
		p.deleteRuntimeMetricTarget(fileInfo.Pid(), fileInfo.Ns())
	}
}

func (p *Tracer) goOffsetsTargetMap() mapKeyPutDeleter {
	if p.goOffsetsMap != nil {
		return p.goOffsetsMap
	}
	if p.bpfObjects.GoOffsetsMap != nil {
		return p.bpfObjects.GoOffsetsMap
	}
	return nil
}

func (p *Tracer) runtimeMetricTargetMap() mapKeyPutDeleter {
	if p.goRuntimeMetricTargetMap != nil {
		return p.goRuntimeMetricTargetMap
	}
	if p.bpfObjects.GoRuntimeMetricTargets != nil {
		return p.bpfObjects.GoRuntimeMetricTargets
	}
	return nil
}

func (p *Tracer) markGoOffsetsActive(fileInfo *exec.FileInfo) {
	if p == nil || fileInfo == nil {
		return
	}
	p.goOffsetsMu.Lock()
	delete(p.staleGoOffsets, goOffsetsMapKey(fileInfo))
	p.goOffsetsMu.Unlock()
}

func (p *Tracer) markGoOffsetsStale(dev, ino uint64) {
	if p == nil {
		return
	}
	identity := executableIdentity{Dev: kernelDeviceNumber(dev), Ino: ino}
	p.goOffsetsMu.Lock()
	if p.staleGoOffsets == nil {
		p.staleGoOffsets = map[executableIdentity]struct{}{}
	}
	p.staleGoOffsets[identity] = struct{}{}
	p.goOffsetsMu.Unlock()
}

func (p *Tracer) drainStaleGoOffsetsLocked(offsetsMap mapKeyPutDeleter) {
	for stale := range p.staleGoOffsets {
		err := offsetsMap.Delete(stale)
		if err == nil || errors.Is(err, ebpf.ErrKeyNotExist) {
			delete(p.staleGoOffsets, stale)
		}
	}
}

func (p *Tracer) drainStaleGoOffsets() {
	if p == nil {
		return
	}
	offsetsMap := p.goOffsetsTargetMap()
	if offsetsMap == nil {
		return
	}
	p.goOffsetsMu.Lock()
	defer p.goOffsetsMu.Unlock()
	p.drainStaleGoOffsetsLocked(offsetsMap)
}

func (p *Tracer) deleteGoOffsets(identity executableIdentity) {
	if p == nil {
		return
	}
	p.goOffsetsMu.Lock()
	defer p.goOffsetsMu.Unlock()

	delete(p.staleGoOffsets, identity)
	if offsetsMap := p.goOffsetsTargetMap(); offsetsMap != nil {
		_ = offsetsMap.Delete(identity)
	}
}

func (p *Tracer) clearExecutableState(identity executableIdentity) {
	delete(p.goChannelOffsetsByExecutable, identity)
	delete(p.goAutoSDKActivationByExecutable, identity)
	delete(p.embeddedSDKActivationByExecutable, identity)
	delete(p.goRuntimeMetricMaskByExecutable, identity)
	delete(p.goRuntimeGCGoalSourceByExecutable, identity)
}

func (p *Tracer) RollbackUncommittedOffsets(fileInfo *exec.FileInfo, keepExecutable bool) {
	if p == nil || fileInfo == nil {
		return
	}

	if !keepExecutable {
		identity := goOffsetsMapKey(fileInfo)
		p.deleteGoOffsets(identity)
		p.clearExecutableState(identity)
	}

	if p.pidsFilter == nil || !slices.Contains(p.pidsFilter.ProcPIDs(ebpfcommon.PIDTypeGo), fileInfo.Pid()) {
		p.deleteRuntimeMetricTarget(fileInfo.Pid(), fileInfo.Ns())
	}
}

func (p *Tracer) putGoOffsets(identity executableIdentity, offTable BpfOffTableT) error {
	offsetsMap := p.goOffsetsTargetMap()
	if offsetsMap == nil {
		return errors.New("go offsets map is unavailable")
	}

	p.goOffsetsMu.Lock()
	defer p.goOffsetsMu.Unlock()

	delete(p.staleGoOffsets, identity)
	p.drainStaleGoOffsetsLocked(offsetsMap)

	return offsetsMap.Put(identity, offTable)
}

func setFramerPaddingOffset(
	offTable *BpfOffTableT,
	offsets *goexec.Offsets,
	symbol string,
	field goexec.GoOffset,
) {
	if offTable == nil || offsets == nil {
		return
	}
	for _, fn := range offsets.Funcs[symbol] {
		if fn.Symbol == symbol && fn.PadStart != 0 && fn.PadOffset != 0 {
			offTable.Table[field] = fn.PadOffset
			return
		}
	}
}

func setEchoOffsets(offTable *BpfOffTableT, offsets *goexec.Offsets) {
	fields := [...]goexec.GoOffset{
		goexec.EchoV5ContextPathPos,
		goexec.EchoV4ContextPathPos,
		goexec.EchoV5ContextRequestPos,
		goexec.EchoV4ContextRequestPos,
	}
	initMissingGoOffsets(offTable, fields[:])
	for _, field := range fields {
		if value, ok := offsets.Field[field].(uint64); ok {
			offTable.Table[field] = value
		}
	}
}

func initMissingGoOffsets(offTable *BpfOffTableT, fields []goexec.GoOffset) {
	if offTable == nil {
		return
	}

	for _, field := range fields {
		offTable.Table[field] = missingGoOffset
	}
}

func setGoAutoSDKSpanContextOffsets(offTable *BpfOffTableT, offsets *goexec.Offsets) {
	if offTable == nil || offsets == nil {
		return
	}

	for _, field := range goAutoSDKSpanContextOffsetFields {
		if value, ok := offsets.Field[field].(uint64); ok {
			offTable.Table[field] = value
		}
	}
}

type mapKeyDeleter interface {
	Delete(key any) error
}

type mapKeyPutter interface {
	Put(key, value any) error
}

type mapKeyPutDeleter interface {
	mapKeyDeleter
	mapKeyPutter
}

func resetGoAutoSDKActivationAttempts(
	attempts mapKeyDeleter,
	pid app.PID,
	generation uint64,
	log *slog.Logger,
) error {
	if attempts == nil {
		return nil
	}

	var cleanupErrors []error
	for sdk := range goSDKCount {
		for attempt := range uint8(goAutoSDKActivationMaxAttempts) {
			key := BpfGoAutoActivationAttemptKeyT{
				Generation: generation,
				Pid:        uint32(pid),
				Attempt:    attempt,
				Sdk:        sdk,
			}
			if err := attempts.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				if log != nil {
					log.Warn("resetting Go Auto SDK activation attempt failed",
						"pid", pid, "attempt", attempt, "error", err)
				}
				cleanupErrors = append(cleanupErrors,
					fmt.Errorf("delete activation attempt %d for PID %d: %w", attempt, pid, err))
			}
		}
	}
	return errors.Join(cleanupErrors...)
}

func retryGoAutoSDKActivationAttemptCleanup(
	attempts mapKeyDeleter,
	pid app.PID,
	generations []uint64,
	log *slog.Logger,
) ([]uint64, error) {
	var pending []uint64
	var cleanupErrors []error
	for _, generation := range generations {
		if err := resetGoAutoSDKActivationAttempts(attempts, pid, generation, log); err != nil {
			pending = append(pending, generation)
			cleanupErrors = append(cleanupErrors, err)
		}
	}

	return pending, errors.Join(cleanupErrors...)
}

func activateGoAutoSDKTarget(
	targets mapKeyPutter,
	attempts mapKeyDeleter,
	active map[app.PID]goAutoSDKTargetState,
	nextGeneration *uint64,
	pid app.PID,
	log *slog.Logger,
) (uint64, error) {
	current := active[pid]
	if current.generation != 0 && !current.needsRotation {
		current.cleanupGenerations, _ = retryGoAutoSDKActivationAttemptCleanup(
			attempts,
			pid,
			current.cleanupGenerations,
			log,
		)
		active[pid] = current
		return current.generation, nil
	}

	(*nextGeneration)++
	if *nextGeneration == 0 {
		(*nextGeneration)++
	}
	generation := *nextGeneration
	key := uint32(pid)
	if err := targets.Put(&key, &generation); err != nil {
		return generation, err
	}

	if current.generation != 0 {
		current.cleanupGenerations = append(current.cleanupGenerations, current.generation)
	}
	current.cleanupGenerations, _ = retryGoAutoSDKActivationAttemptCleanup(
		attempts,
		pid,
		current.cleanupGenerations,
		log,
	)
	active[pid] = goAutoSDKTargetState{
		generation:         generation,
		cleanupGenerations: current.cleanupGenerations,
	}

	return generation, nil
}

func deactivateGoAutoSDKTarget(
	targets mapKeyPutDeleter,
	attempts mapKeyDeleter,
	active map[app.PID]goAutoSDKTargetState,
	pid app.PID,
	log *slog.Logger,
) error {
	state := active[pid]
	key := uint32(pid)
	var cleanupErr error
	if err := targets.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		disabled := uint64(0)
		if updateErr := targets.Put(&key, &disabled); updateErr != nil {
			if state.generation != 0 {
				state.needsRotation = true
			}
			state.cleanupGenerations, cleanupErr = retryGoAutoSDKActivationAttemptCleanup(
				attempts,
				pid,
				state.cleanupGenerations,
				log,
			)
			active[pid] = state
			return errors.Join(err, updateErr, cleanupErr)
		}
	}

	if state.generation != 0 {
		state.cleanupGenerations = append(state.cleanupGenerations, state.generation)
		state.generation = 0
		state.needsRotation = false
	}
	state.cleanupGenerations, cleanupErr = retryGoAutoSDKActivationAttemptCleanup(
		attempts,
		pid,
		state.cleanupGenerations,
		log,
	)
	if len(state.cleanupGenerations) == 0 {
		delete(active, pid)
	} else {
		active[pid] = state
	}

	return cleanupErr
}

func (p *Tracer) enableGoAutoSDKTarget(
	pid app.PID,
	dev uint64,
	ino uint64,
	startTime uint64,
) (uint64, error) {
	targets, attempts := p.goAutoSDKMaps()
	if targets == nil {
		return 0, nil
	}
	if p.goAutoSDKTargets == nil {
		p.goAutoSDKTargets = map[app.PID]goAutoSDKTargetState{}
	}

	generation, err := activateGoAutoSDKTarget(
		targets,
		attempts,
		p.goAutoSDKTargets,
		&p.goAutoSDKTargetGeneration,
		pid,
		p.log,
	)
	if err != nil {
		if p.log != nil {
			p.log.Warn("enabling Go Auto SDK target failed",
				"pid", pid, "generation", generation, "error", err)
		}
		return generation, err
	}

	state := p.goAutoSDKTargets[pid]
	state.dev = dev
	state.ino = ino
	if startTime != 0 {
		state.startTime = startTime
	}
	p.goAutoSDKTargets[pid] = state
	return generation, nil
}

func (p *Tracer) disableGoAutoSDKTarget(pid app.PID) {
	targets, attempts := p.goAutoSDKMaps()
	if targets == nil {
		delete(p.goAutoSDKTargets, pid)
		return
	}

	if err := deactivateGoAutoSDKTarget(
		targets,
		attempts,
		p.goAutoSDKTargets,
		pid,
		p.log,
	); err != nil && p.log != nil {
		p.log.Warn("disabling Go Auto SDK target failed", "pid", pid, "error", err)
	}
}

func (p *Tracer) goAutoSDKMaps() (mapKeyPutDeleter, mapKeyDeleter) {
	targets := p.goAutoSDKTargetMap
	if targets == nil && p.bpfObjects.GoAutoTargets != nil {
		targets = p.bpfObjects.GoAutoTargets
	}
	attempts := p.goAutoSDKAttemptMap
	if attempts == nil && p.bpfObjects.GoAutoActivationAttempts != nil {
		attempts = p.bpfObjects.GoAutoActivationAttempts
	}
	return targets, attempts
}

func readGoAutoSDKProcessStartTime(pid app.PID) (uint64, error) {
	process, err := procfs.NewProc(int(pid))
	if err != nil {
		return 0, fmt.Errorf("opening process: %w", err)
	}
	stat, err := process.Stat()
	if err != nil {
		return 0, fmt.Errorf("reading process stat: %w", err)
	}
	return stat.Starttime, nil
}

func attachGoAutoSDKActivationProbe(
	probe goAutoSDKActivationProbe,
	pid app.PID,
	dev uint64,
	ino uint64,
	startTime uint64,
) (io.Closer, error) {
	if probe.program == nil {
		return nil, errors.New("process-scoped Go Auto SDK activation probe is incomplete")
	}

	target, err := openTargetExecutable(pid, dev, ino)
	if err != nil {
		return nil, err
	}
	defer target.Close()
	if err := validateGoAutoSDKProcessStartTime(pid, startTime); err != nil {
		return nil, err
	}

	targetPath := fmt.Sprintf("/proc/self/fd/%d", target.Fd())
	executable, err := link.OpenExecutable(targetPath)
	if err != nil {
		return nil, fmt.Errorf("opening target executable: %w", err)
	}

	activationLink, err := uprobe.Attach(
		executable,
		targetPath,
		probe.program,
		goAutoSDKActivationUprobeOptions(probe, pid),
	)
	if err != nil {
		return nil, err
	}
	if err := validateGoAutoSDKProcessStartTime(pid, startTime); err != nil {
		_ = activationLink.Close()
		return nil, err
	}
	return activationLink, nil
}

// openTargetExecutable opens the executable of pid, and fails when it is no
// longer the dev:ino the probes were resolved for.
func openTargetExecutable(pid app.PID, dev, ino uint64) (*os.File, error) {
	target, err := os.Open(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return nil, fmt.Errorf("opening target executable: %w", err)
	}

	info, err := target.Stat()
	if err != nil {
		_ = target.Close()
		return nil, fmt.Errorf("stating target executable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = target.Close()
		return nil, errors.New("reading target executable identity")
	}
	actualDev := normalizeDeviceID(stat.Dev)
	if actualDev != dev || stat.Ino != ino {
		_ = target.Close()
		return nil, fmt.Errorf(
			"target executable identity changed: got %d:%d, want %d:%d",
			actualDev,
			stat.Ino,
			dev,
			ino,
		)
	}
	return target, nil
}

func validateGoAutoSDKProcessStartTime(pid app.PID, expected uint64) error {
	if expected == 0 {
		return nil
	}

	actual, err := readGoAutoSDKProcessStartTime(pid)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("target process identity changed: got %d, want %d", actual, expected)
	}
	return nil
}

func goAutoSDKActivationUprobeOptions(
	probe goAutoSDKActivationProbe,
	pid app.PID,
) uprobe.Options {
	return uprobe.Options{
		Addresses: append([]uint64{probe.offset}, probe.offsets...),
		PID:       uint32(pid),
	}
}

func (p *Tracer) RegisterProcessScopedGoProbe(
	dev uint64,
	ino uint64,
	candidate ebpfcommon.GoProbe,
) {
	if p == nil || !candidate.ProcessScoped || candidate.Probe == nil {
		return
	}
	if isGoExceptionSymbol(candidate.Symbol) {
		p.registerExceptionProbe(executableIdentity{Dev: dev, Ino: ino}, candidate)
		return
	}
	if candidate.Probe.Start == nil {
		return
	}

	p.goAutoSDKTargetsMu.Lock()
	defer p.goAutoSDKTargetsMu.Unlock()

	if p.goAutoSDKActivationProbes == nil {
		p.goAutoSDKActivationProbes = map[goAutoSDKExecutableKey]goAutoSDKActivationProbe{}
	}
	executable := goAutoSDKExecutableKey{dev: dev, ino: ino, sdk: goExternalSDK}
	if candidate.Symbol == embeddedSDKActivationProbeSymbols[3] {
		executable.sdk = goEmbeddedSDK
	}
	probe, exists := p.goAutoSDKActivationProbes[executable]
	if exists && probe.program != nil {
		if probe.offset != candidate.Probe.StartOffset && !slices.Contains(probe.offsets, candidate.Probe.StartOffset) {
			probe.offsets = append(probe.offsets, candidate.Probe.StartOffset)
			p.closeGoAutoSDKActivationLinksLocked(func(_ goAutoSDKActivationLinkKey, activationLink goAutoSDKActivationLink) bool {
				return activationLink.executable == executable
			})
		}
	} else {
		probe = goAutoSDKActivationProbe{program: candidate.Probe.Start, offset: candidate.Probe.StartOffset}
	}
	p.goAutoSDKActivationProbes[executable] = probe
	for pid, state := range p.goAutoSDKTargets {
		if state.dev != dev || state.ino != ino {
			continue
		}
		if err := p.ensureGoAutoSDKActivationLinkLocked(pid, ino, state.generation); err != nil &&
			p.log != nil {
			p.log.Warn("attaching process-scoped Go Auto SDK activation probe failed",
				"pid", pid, "generation", state.generation, "error", err)
		}
	}
}

func (p *Tracer) UnregisterProcessScopedGoProbes(dev, ino uint64) {
	if p == nil {
		return
	}

	p.unregisterExceptionProbes(executableIdentity{Dev: dev, Ino: ino})

	p.goAutoSDKTargetsMu.Lock()
	defer p.goAutoSDKTargetsMu.Unlock()

	for sdk := range goSDKCount {
		delete(p.goAutoSDKActivationProbes, goAutoSDKExecutableKey{dev: dev, ino: ino, sdk: sdk})
	}
	p.closeGoAutoSDKActivationLinksLocked(func(_ goAutoSDKActivationLinkKey, activationLink goAutoSDKActivationLink) bool {
		return activationLink.executable.dev == dev && activationLink.executable.ino == ino
	})
}

func (p *Tracer) ensureGoAutoSDKActivationLinkLocked(
	pid app.PID,
	ino uint64,
	generation uint64,
) error {
	var attachErrors []error
	for sdk := range goSDKCount {
		attachErrors = append(attachErrors, p.ensureGoSDKActivationLinkLocked(pid, ino, generation, sdk))
	}
	return errors.Join(attachErrors...)
}

func (p *Tracer) ensureGoSDKActivationLinkLocked(pid app.PID, ino, generation uint64, sdk uint8) error {
	if generation == 0 {
		return nil
	}

	state, ok := p.goAutoSDKTargets[pid]
	activated := state.activated
	if sdk == goEmbeddedSDK {
		activated = state.embeddedActivated
	}
	if !ok || state.generation != generation || state.ino != ino || activated {
		return nil
	}

	key := goAutoSDKActivationLinkKey{pid: pid, generation: generation, sdk: sdk}
	if _, ok := p.goAutoSDKActivationLinks[key]; ok {
		return nil
	}

	executable := goAutoSDKExecutableKey{dev: state.dev, ino: ino, sdk: sdk}
	probe, ok := p.goAutoSDKActivationProbes[executable]
	if !ok {
		return nil
	}

	attach := p.attachGoAutoSDKProbe
	if attach == nil {
		attach = attachGoAutoSDKActivationProbe
	}
	activationLink, err := attach(probe, pid, state.dev, ino, state.startTime)
	if err != nil {
		return err
	}
	if activationLink == nil {
		return errors.New("process-scoped Go Auto SDK activation probe returned no link")
	}

	if p.goAutoSDKActivationLinks == nil {
		p.goAutoSDKActivationLinks = map[goAutoSDKActivationLinkKey]goAutoSDKActivationLink{}
	}
	p.goAutoSDKActivationLinks[key] = goAutoSDKActivationLink{
		executable: executable,
		link:       &onceCloser{closer: activationLink},
	}
	return nil
}

func (p *Tracer) closeGoAutoSDKActivationLinksLocked(
	match func(goAutoSDKActivationLinkKey, goAutoSDKActivationLink) bool,
) {
	for key, activationLink := range p.goAutoSDKActivationLinks {
		if !match(key, activationLink) {
			continue
		}

		delete(p.goAutoSDKActivationLinks, key)
		if err := activationLink.link.Close(); err != nil && p.log != nil {
			p.log.Debug("closing process-scoped Go Auto SDK activation probe failed",
				"pid", key.pid, "generation", key.generation, "error", err)
		}
	}
}

func (p *Tracer) closeAllGoAutoSDKActivationLinks() error {
	if p == nil {
		return nil
	}

	p.goAutoSDKTargetsMu.Lock()
	defer p.goAutoSDKTargetsMu.Unlock()

	p.closeGoAutoSDKActivationLinksLocked(func(goAutoSDKActivationLinkKey, goAutoSDKActivationLink) bool {
		return true
	})
	return nil
}

func (p *Tracer) handleGoAutoSDKActivationEvent(record *ringbuf.Record) (bool, error) {
	if len(record.RawSample) == 0 ||
		record.RawSample[0] != ebpfcommon.EventTypeGoAutoActivated {
		return false, nil
	}

	event, err := ebpfcommon.ReinterpretCast[goAutoSDKActivationEvent](record.RawSample)
	if err != nil {
		return true, err
	}

	key := goAutoSDKActivationLinkKey{
		pid:        app.PID(event.Pid),
		generation: event.Generation,
		sdk:        event.SDK,
	}

	p.goAutoSDKTargetsMu.Lock()
	defer p.goAutoSDKTargetsMu.Unlock()

	state, ok := p.goAutoSDKTargets[key.pid]
	if !ok || state.generation != key.generation {
		return true, nil
	}
	activationLink, ok := p.goAutoSDKActivationLinks[key]
	if !ok {
		return true, nil
	}

	if key.sdk == goEmbeddedSDK {
		state.embeddedActivated = true
	} else {
		state.activated = true
	}
	p.goAutoSDKTargets[key.pid] = state
	delete(p.goAutoSDKActivationLinks, key)
	if err := activationLink.link.Close(); err != nil && p.log != nil {
		p.log.Debug("closing completed Go Auto SDK activation probe failed",
			"pid", key.pid, "generation", key.generation, "error", err)
	}
	return true, nil
}

func (p *Tracer) recordGoChannelOffsetAvailability(fileInfo *exec.FileInfo, offsets *goexec.Offsets) {
	if p == nil || fileInfo == nil {
		return
	}

	if p.goChannelOffsetsByExecutable == nil {
		p.goChannelOffsetsByExecutable = map[executableIdentity]bool{}
	}

	identity := goOffsetsMapKey(fileInfo)
	hasOffsets := offsets.HasGoChannelOffsets()
	p.goChannelOffsetsByExecutable[identity] = hasOffsets
	p.currentBinary = identity

	if !hasOffsets && p.log != nil {
		p.log.Debug("skipping Go channel link probes for binary with missing runtime.hchan offsets",
			"pid", fileInfo.Pid(), "ino", identity.Ino, "cmd", fileInfo.CmdExePath())
	}
}

func (p *Tracer) recordGoRuntimeMetricAvailability(fileInfo *exec.FileInfo, offsets *goexec.Offsets) {
	if p == nil || !p.runtimeMetricsEnabled || fileInfo == nil {
		return
	}

	if p.goRuntimeMetricMaskByExecutable == nil {
		p.goRuntimeMetricMaskByExecutable = map[executableIdentity]uint64{}
	}
	if p.goRuntimeGCGoalSourceByExecutable == nil {
		p.goRuntimeGCGoalSourceByExecutable = map[executableIdentity]goRuntimeGCGoalSource{}
	}

	identity := goOffsetsMapKey(fileInfo)
	mask := goRuntimeMetricMask(offsets)
	gcGoalSource := selectGoRuntimeGCGoalSource(
		offsets,
		goexec.RuntimeMetricGCGoalArgumentSupported(fileInfo.ELF()),
	)
	if gcGoalSource != goRuntimeGCGoalSourceNone {
		mask |= goRuntimeMetricMemoryGCGoalMask
	}
	p.goRuntimeGCGoalSourceByExecutable[identity] = gcGoalSource
	includesSystem, modeKnown := goexec.RuntimeMetricGoroutineCountMode(fileInfo.ELF())
	if hasGoRuntimeGoroutineCountOffsets(offsets, includesSystem, modeKnown) {
		mask |= goRuntimeMetricGoroutineCountMask
	}
	supportsStableHeapSnapshotVersion, err := goexec.SupportsGoRuntimeMemoryMetrics(fileInfo.ELF())
	if err != nil && p.log != nil {
		p.log.Debug("Go runtime memory metric version detection failed",
			"pid", fileInfo.Pid(),
			"ino", identity.Ino,
			"cmd", fileInfo.CmdExePath(),
			"error", err)
	}

	heapMetricsEnabled := mask&goRuntimeMetricHeapSnapshotMask != 0
	nextGenResolved := false
	if offsets != nil {
		nextGenResolved = len(offsets.Funcs[goRuntimeMetricHeapSnapshotSymbol]) > 0
	}

	if !supportsStableHeapSnapshotVersion {
		mask &^= goRuntimeMetricHeapSnapshotMask
	} else if heapMetricsEnabled && !nextGenResolved {
		mask &^= goRuntimeMetricHeapSnapshotMask
		if p.log != nil {
			p.log.Warn("Go runtime heap metric symbol unresolved; using scalar fallback",
				"pid", fileInfo.Pid(),
				"ino", identity.Ino,
				"cmd", fileInfo.CmdExePath(),
				"missing_probe", goRuntimeMetricHeapSnapshotSymbol,
				"fallback_probe", goRuntimeMetricGCMarkDoneSymbol)
		}
	}
	p.goRuntimeMetricMaskByExecutable[identity] = mask

	if p.log != nil {
		p.log.Debug("Go runtime metric availability",
			"pid", fileInfo.Pid(),
			"ino", identity.Ino,
			"cmd", fileInfo.CmdExePath(),
			"available_mask", mask,
			"base_available", hasBaseGoRuntimeMetrics(mask),
			"cpu_time_available", mask&goRuntimeMetricCPUTimeMask != 0,
			"memory_available", mask&goRuntimeMetricMemoryUsedMask != 0,
			"goroutine_count_available", mask&goRuntimeMetricGoroutineCountMask != 0,
			"memory_gc_goal_available", mask&goRuntimeMetricMemoryGCGoalMask != 0,
			"memory_gc_goal_source", gcGoalSource,
			"gc_pause_histogram_available", mask&goRuntimeMetricGCPauseHistogramMask != 0,
			"schedule_duration_histogram_available", mask&goRuntimeMetricScheduleDurationHistogramMask != 0)
	}
}

func (p *Tracer) recordGoAutoSDKActivationSupport(fileInfo *exec.FileInfo, offsets *goexec.Offsets) {
	if p == nil || fileInfo == nil {
		return
	}

	if p.goAutoSDKActivationByExecutable == nil {
		p.goAutoSDKActivationByExecutable = map[executableIdentity]bool{}
	}

	identity := goOffsetsMapKey(fileInfo)
	p.goAutoSDKActivationByExecutable[identity] = offsets.SupportsGoAutoSDKActivation()
	if p.embeddedSDKActivationByExecutable == nil {
		p.embeddedSDKActivationByExecutable = map[executableIdentity]bool{}
	}
	p.embeddedSDKActivationByExecutable[identity] = offsets.SupportsEmbeddedSDKActivation()
}

func selectGoRuntimeGCGoalSource(
	offsets *goexec.Offsets,
	goalArgumentSupported bool,
) goRuntimeGCGoalSource {
	if offsets == nil {
		return goRuntimeGCGoalSourceNone
	}
	if hasGoRuntimeMetricOffsets(offsets, goexec.RuntimeGCControllerHeapGoalPos) {
		return goRuntimeGCGoalSourceHeapGoalField
	}
	if len(offsets.Funcs[goRuntimeMetricGCGoalSymbol]) > 0 && goalArgumentSupported {
		return goRuntimeGCGoalSourcePaceScavengerArgument
	}
	return goRuntimeGCGoalSourceNone
}

func goRuntimeMetricMask(offsets *goexec.Offsets) uint64 {
	if offsets == nil {
		return 0
	}

	mask := goRuntimeMetricProcessorLimitMask
	for _, group := range goRuntimeMetricOffsetGroups {
		if hasGoRuntimeMetricOffsets(offsets, group.fields...) {
			mask |= group.mask
		}
	}
	if !hasSupportedGoRuntimeHistogramLayout(offsets) {
		mask &^= goRuntimeMetricHistogramMask
	}

	return mask
}

func hasSupportedGoRuntimeHistogramLayout(offsets *goexec.Offsets) bool {
	underflowOffset, underflowOK := offsets.Field[goexec.RuntimeTimeHistogramUnderflowPos].(uint64)
	overflowOffset, overflowOK := offsets.Field[goexec.RuntimeTimeHistogramOverflowPos].(uint64)
	if !underflowOK || !overflowOK {
		return false
	}

	expectedUnderflowOffset := goRuntimeHistogramMaxBuckets * goRuntimeHistogramBucketSize
	return underflowOffset == expectedUnderflowOffset &&
		overflowOffset == expectedUnderflowOffset+goRuntimeHistogramBucketSize
}

func hasGoRuntimeMetricOffsets(offsets *goexec.Offsets, fields ...goexec.GoOffset) bool {
	if offsets == nil {
		return false
	}
	for _, field := range fields {
		if _, ok := offsets.Field[field].(uint64); !ok {
			return false
		}
	}
	return true
}

func hasGoRuntimeGoroutineCountOffsets(
	offsets *goexec.Offsets,
	includesSystem bool,
	modeKnown bool,
) bool {
	if !modeKnown || !hasGoRuntimeMetricOffsets(offsets, goRuntimeGoroutineCountCommonOffsetFields[:]...) {
		return false
	}
	return includesSystem || hasGoRuntimeMetricOffsets(offsets, goexec.RuntimeSchedNgSysPos)
}

func hasBaseGoRuntimeMetrics(mask uint64) bool {
	return mask&goRuntimeMetricBaseMask == goRuntimeMetricBaseMask
}

// registerRuntimeMetricTarget writes per-process Go runtime global addresses
// into BPF. Offsets stay inode-scoped in go_offsets_map, but these addresses
// are process-scoped for PIE/ASLR and must follow the PID allow lifecycle.
func (p *Tracer) registerRuntimeMetricTarget(pid app.PID, ns uint32, fileInfo *exec.FileInfo) {
	targetMap := p.runtimeMetricTargetMap()
	if !p.runtimeMetricsEnabled || fileInfo == nil || targetMap == nil {
		return
	}
	identity := goOffsetsMapKey(fileInfo)
	availableMask := p.goRuntimeMetricMaskByExecutable[identity]
	if !hasBaseGoRuntimeMetrics(availableMask) {
		return
	}

	pidInfo, err := runtimeMetricPIDInfo(pid, ns)
	if err != nil {
		p.log.Debug("runtime metrics PID key lookup failed", "pid", pid, "ns", ns, "error", err)
		return
	}

	symbols, err := goexec.ResolveRuntimeMetricSymbols(fileInfo, pid)
	if err != nil {
		p.log.Debug("runtime metrics disabled for executable", "pid", pid, "ino", fileInfo.Ino(), "error", err)
		return
	}
	availableMask = p.goRuntimeMetricMaskForSymbols(fileInfo, availableMask, symbols)
	p.goRuntimeMetricMaskByExecutable[identity] = availableMask
	generation := fileInfo.RuntimeMetricGeneration(pid)
	if generation == 0 {
		generation = ebpfcommon.NewRuntimeMetricGeneration()
	}

	value := BpfGoRuntimeMetricTargetT{
		MemstatsAddr:                 symbols.MemstatsAddr,
		GcControllerAddr:             symbols.GCControllerAddr,
		GomaxprocsAddr:               symbols.GOMAXPROCSAddr,
		WorkAddr:                     symbols.WorkAddr,
		AvailableMask:                availableMask,
		SizeClassToSizesAddr:         symbols.SizeClassToSizesAddr,
		SchedAddr:                    symbols.SchedAddr,
		AllglenAddr:                  symbols.AllgLenAddr,
		AllpAddr:                     symbols.AllpAddr,
		GoroutineCountIncludesSystem: symbols.GoroutineCountIncludesSystem,
		GcGoalSource:                 uint32(p.goRuntimeGCGoalSourceByExecutable[identity]),
		Generation:                   generation,
	}

	if err := targetMap.Put(pidInfo, value); err != nil {
		p.log.Debug("setting runtime metric target failed", "pid", pid, "ino", fileInfo.Ino(), "error", err)
		return
	}
	fileInfo.SetRuntimeMetricGeneration(pid, generation)

	if p.runtimeMetricTargetKeys == nil {
		p.runtimeMetricTargetKeys = map[runtimeMetricTargetKey]BpfPidInfoT{}
	}
	p.runtimeMetricTargetKeys[runtimeMetricTargetKey{pid: pid, ns: ns}] = pidInfo
}

func (p *Tracer) goRuntimeMetricMaskForSymbols(
	fileInfo *exec.FileInfo,
	mask uint64,
	symbols goexec.RuntimeMetricSymbols,
) uint64 {
	if mask&goRuntimeMetricMemoryAllocsMask != 0 && symbols.SizeClassToSizesAddr == 0 {
		mask &^= goRuntimeMetricMemoryAllocsMask
		if p.log != nil {
			p.log.Warn("Go runtime size-class table symbol unresolved; disabling allocation metrics",
				"pid", fileInfo.Pid(),
				"ino", fileInfo.Ino(),
				"cmd", fileInfo.CmdExePath())
		}
	}

	if mask&goRuntimeMetricGoroutineCountMask != 0 &&
		(symbols.SchedAddr == 0 || symbols.AllgLenAddr == 0 || symbols.AllpAddr == 0 ||
			!symbols.GoroutineCountModeKnown) {
		mask &^= goRuntimeMetricGoroutineCountMask
		if p.log != nil {
			p.log.Warn("Go runtime goroutine count metadata unresolved; disabling goroutine metric",
				"pid", fileInfo.Pid(),
				"ino", fileInfo.Ino(),
				"cmd", fileInfo.CmdExePath())
		}
	}

	if mask&goRuntimeMetricHistogramMask != 0 && symbols.SchedAddr == 0 {
		mask &^= goRuntimeMetricHistogramMask
		if p.log != nil {
			p.log.Warn("Go runtime scheduler symbol unresolved; disabling histogram metrics",
				"pid", fileInfo.Pid(),
				"ino", fileInfo.Ino(),
				"cmd", fileInfo.CmdExePath())
		}
	}
	return mask
}

// deleteRuntimeMetricTarget removes process-scoped runtime metadata whenever
// the process is no longer eligible for runtime metric collection.
func (p *Tracer) deleteRuntimeMetricTarget(pid app.PID, ns uint32) {
	pidInfo, ok := p.runtimeMetricTargetKeys[runtimeMetricTargetKey{pid: pid, ns: ns}]
	if !ok {
		var err error
		pidInfo, err = runtimeMetricPIDInfo(pid, ns)
		if err != nil {
			p.log.Debug("runtime metrics PID key lookup failed", "pid", pid, "ns", ns, "error", err)
			return
		}
	}

	if targetMap := p.runtimeMetricTargetMap(); targetMap != nil {
		_ = targetMap.Delete(pidInfo)
	}
	delete(p.runtimeMetricTargetKeys, runtimeMetricTargetKey{pid: pid, ns: ns})
}

func runtimeMetricPIDInfo(pid app.PID, ns uint32) (BpfPidInfoT, error) {
	// HostPid stays zero: go_runtime_metric_targets is keyed on {user_pid, ns}
	// (see go_runtime_metric_target_lookup in bpf/gotracer/go_runtime.c).
	pidInfo := BpfPidInfoT{
		UserPid: uint32(pid),
		Ns:      ns,
	}

	pids, err := procs.FindNamespacedPids(pid)
	if err != nil {
		return BpfPidInfoT{}, fmt.Errorf("reading namespaced PIDs: %w", err)
	}
	if len(pids) == 0 {
		return pidInfo, nil
	}

	pidInfo.UserPid = uint32(pids[len(pids)-1])
	return pidInfo, nil
}

func (p *Tracer) ProcessBinary(fileInfo *exec.FileInfo) {
	if p == nil {
		return
	}
	if fileInfo == nil {
		p.currentBinary = executableIdentity{}
		return
	}

	p.currentBinary = goOffsetsMapKey(fileInfo)
}

func (p *Tracer) AddCloser(c ...io.Closer) {
	p.closers = append(p.closers, c...)
}

func (p *Tracer) Close() error {
	p.drainStaleGoOffsets()
	p.closeExceptionResources()
	return ebpfcommon.CloseResources(append(p.closers, &p.bpfObjects)...)
}

var goChannelLinkProbeSymbols = []string{
	"runtime.chansend1",
	"runtime.chanrecv1",
	"runtime.chanrecv2",
}

const (
	goRuntimeMetricGCMarkDoneSymbol   = "runtime.gcMarkDone"
	goRuntimeMetricHeapSnapshotSymbol = "runtime.(*scavengeIndex).nextGen"
	goRuntimeMetricGCGoalSymbol       = "runtime.gcPaceScavenger"
)

var goRuntimeMetricProbeSymbols = []string{
	goRuntimeMetricGCMarkDoneSymbol,
	goRuntimeMetricHeapSnapshotSymbol,
	goRuntimeMetricGCGoalSymbol,
}

var goAutoSDKActivationProbeSymbols = []string{
	"go.opentelemetry.io/auto/sdk.(*tracer).start",
	"context.WithValue",
	"go.opentelemetry.io/auto/sdk.(*span).ended",
	"go.opentelemetry.io/otel/internal/global.(*tracer).newSpan",
}

var embeddedSDKActivationProbeSymbols = []string{
	"go.opentelemetry.io/otel/trace.(*autoTracer).start",
	"context.WithValue",
	"go.opentelemetry.io/otel/trace.(*autoSpan).ended",
	"go.opentelemetry.io/otel/trace.noopSpan.tracerProvider",
}

var goAutoSDKActivationPrerequisiteSymbols = []string{
	"go.opentelemetry.io/otel/internal/global.(*tracer).Start",
	"go.opentelemetry.io/auto/sdk.(*tracer).Start",
	"go.opentelemetry.io/otel/internal/global.(*nonRecordingSpan).End",
	"go.opentelemetry.io/auto/sdk.(*span).End",
}

var goHTTP2FlushProbeSymbols = []string{
	"golang.org/x/net/http2.(*Framer).WriteHeaders",
	"golang.org/x/net/http2.(*Framer).WriteContinuation",
	"golang.org/x/net/http2.(*Framer).endWrite",
	"net/http.(*http2Framer).WriteHeaders",
	"net/http.(*http2Framer).WriteContinuation",
	"net/http.(*http2Framer).endWrite",
	"net/http/internal/http2.(*Framer).WriteHeaders",
	"net/http/internal/http2.(*Framer).WriteContinuation",
	"net/http/internal/http2.(*Framer).endWrite",
}

var goH2OwnershipProbeSymbols = []string{
	"golang.org/x/net/http2.(*clientStream).encodeAndWriteHeaders",
	"golang.org/x/net/http2.(*ClientConn).writeHeader",
	"net/http.(*http2clientStream).encodeAndWriteHeaders",
	"net/http.(*http2ClientConn).writeHeader",
	"net/http/internal/http2.(*clientStream).encodeAndWriteHeaders",
	"net/http/internal/http2.(*ClientConn).writeHeader",
	"golang.org/x/net/http2.(*ClientConn).encodeHeaders",
	"net/http.(*http2ClientConn).encodeHeaders",
	"google.golang.org/grpc/internal/transport.(*loopyWriter).clientHeaderHandler",
	"google.golang.org/grpc/internal/transport.(*loopyWriter).originateStream",
}

// GoChannelLinkProbeSymbols returns the Go runtime symbols used to correlate direct channel handoffs.
func GoChannelLinkProbeSymbols() []string {
	return append([]string(nil), goChannelLinkProbeSymbols...)
}

// GoRuntimeMetricProbeSymbols returns every candidate used for per-binary runtime metric probes.
func GoRuntimeMetricProbeSymbols() []string {
	return append([]string(nil), goRuntimeMetricProbeSymbols...)
}

// GoAutoSDKActivationProbeSymbols returns the symbols in activation-safe attachment order.
func GoAutoSDKActivationProbeSymbols() []string {
	return append(append([]string(nil), goAutoSDKActivationProbeSymbols...), embeddedSDKActivationProbeSymbols...)
}

// GoHTTP2FlushProbeSymbols returns the symbols needed by the atomic pre-flush probe groups.
func GoHTTP2FlushProbeSymbols() []string {
	return append([]string(nil), goHTTP2FlushProbeSymbols...)
}

// GoH2OwnershipProbeSymbols returns the symbols used by HTTP/2 ownership probes.
func GoH2OwnershipProbeSymbols() []string {
	return append([]string(nil), goH2OwnershipProbeSymbols...)
}

func (p *Tracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc {
	grpcNewStream := &ebpfcommon.ProbeDesc{Start: p.bpfObjects.ObiUprobeTransportHttp2ClientNewStream}
	if p.cfg != nil && p.cfg.ContextPropagation.HasHeaders() {
		// the return probe only hands the stream to header injection
		grpcNewStream.End = p.bpfObjects.ObiUprobeTransportHttp2ClientNewStreamReturns
	}

	m := map[string][]*ebpfcommon.ProbeDesc{
		// Go runtime
		"runtime.newproc1": {{
			Start: p.bpfObjects.ObiUprobeRuntimeNewproc1,
			End:   p.bpfObjects.ObiUprobeRuntimeNewproc1Return,
		}},
		// Go net/http
		"net/http.serverHandler.ServeHTTP": {{
			Start: p.bpfObjects.ObiUprobeServeHTTP,
		}},
		"net/http.(*response).finishRequest": {{
			End: p.bpfObjects.ObiUprobeServeHTTPReturns,
		}},
		"net/http.(*conn).readRequest": {{
			Start: p.bpfObjects.ObiUprobeReadRequestStart,
			End:   p.bpfObjects.ObiUprobeReadRequestReturns,
		}},
		// Go net/rpc/jsonrpc
		"net/rpc/jsonrpc.(*serverCodec).ReadRequestHeader": {{
			Start: p.bpfObjects.ObiUprobeJsonrpcReadRequestHeader,
			End:   p.bpfObjects.ObiUprobeJsonrpcReadRequestHeaderReturns,
		}},
		"net/http.(*Transport).roundTrip": {{ // HTTP client, works with Client.Do as well as using the RoundTripper directly
			Start: p.bpfObjects.ObiUprobeRoundTrip,
			End:   p.bpfObjects.ObiUprobeRoundTripReturn,
		}},
		"golang.org/x/net/http2.(*ClientConn).roundTrip": {{ // http2 client after 0.22
			Start: p.bpfObjects.ObiUprobeHttp2RoundTrip,
			End:   p.bpfObjects.ObiUprobeRoundTripReturn, // return is the same as for http 1.1
		}},
		"golang.org/x/net/http2.(*ClientConn).RoundTrip": {{ // http2 client
			Start: p.bpfObjects.ObiUprobeHttp2RoundTrip,
			End:   p.bpfObjects.ObiUprobeRoundTripReturn, // return is the same as for http 1.1
		}},
		"net/http.(*http2ClientConn).RoundTrip": {{ // http2 client vendored in Go
			Start: p.bpfObjects.ObiUprobeHttp2RoundTrip,
			End:   p.bpfObjects.ObiUprobeRoundTripReturn, // return is the same as for http 1.1
		}},
		"net/http/internal/http2.(*ClientConn).RoundTrip": {{
			Start: p.bpfObjects.ObiUprobeHttp2RoundTrip,
			End:   p.bpfObjects.ObiUprobeRoundTripReturn,
		}},
		"net/http.(*http2responseWriter).handlerDone": {{
			End: p.bpfObjects.ObiUprobeServeHTTPReturns,
		}},
		"net/http/internal/http2.(*responseWriter).handlerDone": {{
			End: p.bpfObjects.ObiUprobeServeHTTPReturns,
		}},
		"golang.org/x/net/http2.(*responseWriter).handlerDone": {{
			End: p.bpfObjects.ObiUprobeServeHTTPReturns,
		}},
		"golang.org/x/net/http2.(*ClientConn).writeHeaders": {{ // http2 client
			Start: p.bpfObjects.ObiUprobeHttp2WriteHeaders,
		}},
		"net/http.(*http2ClientConn).writeHeaders": {{ // http2 client vendored in Go, but used from http 1.1 transition
			Start: p.bpfObjects.ObiUprobeHttp2WriteHeadersVendored,
		}},
		"net/http/internal/http2.(*ClientConn).writeHeaders": {{
			Start: p.bpfObjects.ObiUprobeHttp2WriteHeadersVendored,
		}},
		"golang.org/x/net/http2.(*responseWriterState).writeHeader": {{ // http2 server request done, capture the response code
			Start: p.bpfObjects.ObiUprobeHttp2ResponseWriterStateWriteHeader,
		}},
		"net/http.(*http2responseWriterState).writeHeader": {{ // same as above, vendored in go
			Start: p.bpfObjects.ObiUprobeHttp2ResponseWriterStateWriteHeader,
		}},
		"net/http/internal/http2.(*responseWriterState).writeHeader": {{
			Start: p.bpfObjects.ObiUprobeHttp2ResponseWriterStateWriteHeader,
		}},
		"net/http.(*response).WriteHeader": {{
			Start: p.bpfObjects.ObiUprobeHttp2ResponseWriterStateWriteHeader, // http response code capture
		}},
		"golang.org/x/net/http2.(*serverConn).runHandler": {{
			Start: p.bpfObjects.ObiUprobeHttp2serverConnRunHandler, // http2 server connection tracking
		}},
		"net/http.(*http2serverConn).runHandler": {{
			Start: p.bpfObjects.ObiUprobeHttp2serverConnRunHandler, // http2 server connection tracking, vendored in go
		}},
		"net/http/internal/http2.(*serverConn).runHandler": {{
			Start: p.bpfObjects.ObiUprobeHttp2serverConnRunHandlerInternal,
		}},
		"golang.org/x/net/http2.(*serverConn).processHeaders": {{
			Start: p.bpfObjects.ObiUprobeHttp2ServerProcessHeaders, // http2 server request header parsing
		}},
		"net/http.(*http2serverConn).processHeaders": {{
			Start: p.bpfObjects.ObiUprobeHttp2ServerProcessHeaders, // http2 server request header parsing, vendored in go
		}},
		"net/http/internal/http2.(*serverConn).processHeaders": {{
			Start: p.bpfObjects.ObiUprobeHttp2ServerProcessHeaders,
		}},
		"golang.org/x/net/http2.(*serverConn).newWriterAndRequest": {{
			End: p.bpfObjects.ObiUprobeHttp2serverConnNewWriterAndRequestReturns, // hands the traceparent to the stream
		}},
		"net/http.(*http2serverConn).newWriterAndRequest": {{
			End: p.bpfObjects.ObiUprobeHttp2serverConnNewWriterAndRequestReturns,
		}},
		"net/http/internal/http2.(*serverConn).newWriterAndRequest": {{
			End: p.bpfObjects.ObiUprobeHttp2serverConnNewWriterAndRequestReturns,
		}},
		// tracking of tcp connections for black-box propagation
		"net/http.(*conn).serve": {{ // http server
			Start: p.bpfObjects.ObiUprobeConnServe,
			End:   p.bpfObjects.ObiUprobeConnServeRet,
		}},
		"net.(*netFD).Read": {{
			Start: p.bpfObjects.ObiUprobeNetFdRead,
			End:   p.bpfObjects.ObiUprobeNetFdReadRet,
		}},
		"net.(*netFD).Write": {{
			Start: p.bpfObjects.ObiUprobeNetFdWrite,
		}},
		"crypto/tls.(*Conn).Read": {{
			Start: p.bpfObjects.ObiUprobeCryptoTlsRead,
			End:   p.bpfObjects.ObiUprobeCryptoTlsReadRet,
		}},
		"crypto/tls.(*Conn).Write": {{
			Start: p.bpfObjects.ObiUprobeCryptoTlsWrite,
			End:   p.bpfObjects.ObiUprobeCryptoTlsWriteRet,
		}},
		"net.(*netFD).Close": {{
			Start: p.bpfObjects.ObiUprobeNetFdClose,
		}},
		"net/http.(*persistConn).roundTrip": {{ // http client
			Start: p.bpfObjects.ObiUprobePersistConnRoundTrip,
		}},
		// runs on persistConn.writeLoop, the only place the request's connection can be
		// read when the application wraps net.Conn
		"net/http.persistConnWriter.Write": {{
			Start: p.bpfObjects.ObiUprobePersistConnWriterWrite,
		}},
		// sql
		"database/sql.(*DB).queryDC": {{
			Start: p.bpfObjects.ObiUprobeQueryDC,
			End:   p.bpfObjects.ObiUprobeQueryReturn,
		}},
		"database/sql.(*DB).execDC": {{
			Start: p.bpfObjects.ObiUprobeExecDC,
			End:   p.bpfObjects.ObiUprobeQueryReturn,
		}},
		// PostgreSQL lib/pq
		"github.com/lib/pq.network": {{
			End: p.bpfObjects.ObiUprobePqNetworkReturn,
		}},
		// PostgreSQL pgx
		"github.com/jackc/pgx/v5.(*Conn).Query": {{
			Start: p.bpfObjects.ObiUprobePgxQuery,
			End:   p.bpfObjects.ObiUprobePgxQueryReturn,
		}},
		"github.com/jackc/pgx/v5.(*Conn).Exec": {{
			Start: p.bpfObjects.ObiUprobePgxExec,
			End:   p.bpfObjects.ObiUprobePgxQueryReturn,
		}},
		// Go gRPC
		"google.golang.org/grpc.(*Server).handleStream": {{
			Start: p.bpfObjects.ObiUprobeServerHandleStream,
			End:   p.bpfObjects.ObiUprobeServerHandleStreamReturn,
		}},
		"google.golang.org/grpc/internal/transport.(*http2Server).WriteStatus": {{
			Start: p.bpfObjects.ObiUprobeTransportWriteStatus,
		}},
		// in grpc 1.69.0 they renamed the above WriteStatus to writeStatus lowercase
		"google.golang.org/grpc/internal/transport.(*http2Server).writeStatus": {{
			Start: p.bpfObjects.ObiUprobeTransportWriteStatus,
		}},
		"google.golang.org/grpc.(*ClientConn).Invoke": {{
			Start: p.bpfObjects.ObiUprobeClientConnInvoke,
			End:   p.bpfObjects.ObiUprobeClientConnInvokeReturn,
		}},
		"google.golang.org/grpc.(*ClientConn).NewStream": {{
			Start: p.bpfObjects.ObiUprobeClientConnNewStream,
			End:   p.bpfObjects.ObiUprobeClientConnNewStreamReturn,
		}},
		"google.golang.org/grpc.(*ClientConn).Close": {{
			Start: p.bpfObjects.ObiUprobeClientConnClose,
		}},
		"google.golang.org/grpc.(*clientStream).RecvMsg": {{
			End: p.bpfObjects.ObiUprobeClientStreamRecvMsgReturn,
		}},
		"google.golang.org/grpc.(*clientStream).CloseSend": {{
			End: p.bpfObjects.ObiUprobeClientConnInvokeReturn,
		}},
		"google.golang.org/grpc/internal/transport.(*http2Client).NewStream": {grpcNewStream},
		"google.golang.org/grpc/internal/transport.(*http2Server).operateHeaders": {{
			Start: p.bpfObjects.ObiUprobeHttp2ServerOperateHeaders,
		}},
		"google.golang.org/grpc/internal/transport.(*serverHandlerTransport).HandleStreams": {{
			Start: p.bpfObjects.ObiUprobeServerHandlerTransportHandleStreams,
		}},
		// Redis
		"github.com/redis/go-redis/v9/internal/pool.(*Conn).WithWriter": {{
			Start: p.bpfObjects.ObiUprobeRedisWithWriter,
			End:   p.bpfObjects.ObiUprobeRedisWithWriterRet,
		}},
		"github.com/redis/go-redis/v9.(*baseClient)._process": {{
			Start: p.bpfObjects.ObiUprobeRedisProcess,
			End:   p.bpfObjects.ObiUprobeRedisProcessRet,
		}},
		"github.com/redis/go-redis/v9.(*baseClient).pipelineProcessCmds": {{
			Start: p.bpfObjects.ObiUprobeRedisProcess,
			End:   p.bpfObjects.ObiUprobeRedisProcessRet,
		}},
		"github.com/redis/go-redis/v9.(*baseClient).txPipelineProcessCmds": {{
			Start: p.bpfObjects.ObiUprobeRedisProcess,
			End:   p.bpfObjects.ObiUprobeRedisProcessRet,
		}},
		// Kafka Go
		"github.com/segmentio/kafka-go.(*Writer).WriteMessages": {{ // runs on the same gorountine as other requests, finds traceparent info
			Start: p.bpfObjects.ObiUprobeWriterWriteMessages,
			End:   p.bpfObjects.ObiUprobeWriterWriteMessagesRet,
		}},
		"github.com/segmentio/kafka-go.(*Writer).produce": {{ // stores the current topic
			Start: p.bpfObjects.ObiUprobeWriterProduce,
		}},
		"github.com/segmentio/kafka-go.(*Client).roundTrip": {{ // has the goroutine connection with (*Writer).produce and msg* connection with protocol.RoundTrip
			Start: p.bpfObjects.ObiUprobeClientRoundTrip,
		}},
		"github.com/segmentio/kafka-go/protocol.RoundTrip": {{ // used for collecting the connection information
			Start: p.bpfObjects.ObiUprobeProtocolRoundtrip,
			End:   p.bpfObjects.ObiUprobeProtocolRoundtripRet,
		}},
		"github.com/segmentio/kafka-go.(*reader).read": {{ // used for capturing the info for the fetch operations
			Start: p.bpfObjects.ObiUprobeReaderRead,
			End:   p.bpfObjects.ObiUprobeReaderReadRet,
		}},
		"github.com/segmentio/kafka-go.(*reader).sendMessage": {{ // to accurately measure the start time
			Start: p.bpfObjects.ObiUprobeReaderSendMessage,
		}},
		// Kafka sarama
		"github.com/IBM/sarama.(*Broker).write": {{
			Start: p.bpfObjects.ObiUprobeSaramaBrokerWrite,
		}},
		"github.com/IBM/sarama.(*responsePromise).handle": {{
			Start: p.bpfObjects.ObiUprobeSaramaResponsePromiseHandle,
		}},
		"github.com/IBM/sarama.(*Broker).sendInternal": {{
			Start: p.bpfObjects.ObiUprobeSaramaSendInternal,
		}},
		"github.com/Shopify/sarama.(*Broker).write": {{
			Start: p.bpfObjects.ObiUprobeSaramaBrokerWrite,
		}},
		"github.com/Shopify/sarama.(*responsePromise).handle": {{
			Start: p.bpfObjects.ObiUprobeSaramaResponsePromiseHandle,
		}},
		"github.com/Shopify/sarama.(*Broker).sendInternal": {{
			Start: p.bpfObjects.ObiUprobeSaramaSendInternal,
		}},
		// Go OTel SDK
		"go.opentelemetry.io/otel/internal/global.(*tracer).Start": {{
			Start: p.bpfObjects.ObiUprobeTracerStartGlobal,
			End:   p.bpfObjects.ObiUprobeTracerStartReturns,
		}},
		"go.opentelemetry.io/auto/sdk.(*tracer).Start": {{
			Start: p.bpfObjects.ObiUprobeTracerStart,
			End:   p.bpfObjects.ObiUprobeTracerStartReturns,
		}},
		"go.opentelemetry.io/otel/internal/global.(*nonRecordingSpan).End": {{
			Start: p.bpfObjects.ObiUprobeNonRecordingSpanEnd,
		}},
		"go.opentelemetry.io/auto/sdk.(*span).End": {{
			Start: p.bpfObjects.ObiUprobeNonRecordingSpanEnd,
		}},
		"go.opentelemetry.io/otel/internal/global.(*nonRecordingSpan).SetStatus": {{
			Start: p.bpfObjects.ObiUprobeSetStatus,
		}},
		"go.opentelemetry.io/auto/sdk.(*span).SetStatus": {{
			Start: p.bpfObjects.ObiUprobeSetStatus,
		}},
		"go.opentelemetry.io/otel/internal/global.(*nonRecordingSpan).SetAttributes": {{
			Start: p.bpfObjects.ObiUprobeSetAttributes,
		}},
		"go.opentelemetry.io/auto/sdk.(*span).SetAttributes": {{
			Start: p.bpfObjects.ObiUprobeSetAttributes,
		}},
		"go.opentelemetry.io/otel/internal/global.(*nonRecordingSpan).SetName": {{
			Start: p.bpfObjects.ObiUprobeSetName,
		}},
		"go.opentelemetry.io/auto/sdk.(*span).SetName": {{
			Start: p.bpfObjects.ObiUprobeSetName,
		}},
		"go.opentelemetry.io/otel/internal/global.(*nonRecordingSpan).RecordError": {{
			Start: p.bpfObjects.ObiUprobeRecordError,
		}},
		"go.opentelemetry.io/auto/sdk.(*span).RecordError": {{
			Start: p.bpfObjects.ObiUprobeRecordError,
		}},
		// Go MongoDB
		"go.mongodb.org/mongo-driver/x/mongo/driver.Operation.Execute": {{
			Start: p.bpfObjects.ObiUprobeMongoOpExecute,
			End:   p.bpfObjects.ObiUprobeMongoOpExecuteRet,
		}},
		"go.mongodb.org/mongo-driver/v2/x/mongo/driver.Operation.Execute": {{
			Start: p.bpfObjects.ObiUprobeMongoOpExecute,
			End:   p.bpfObjects.ObiUprobeMongoOpExecuteRet,
		}},
		"go.mongodb.org/mongo-driver/x/mongo/driver.Operation.getServerAndConnection": {{
			End: p.bpfObjects.ObiUretprobeMongoV1GetServerAndConnection,
		}},
		"go.mongodb.org/mongo-driver/v2/x/mongo/driver.Operation.getServerAndConnection": {{
			End: p.bpfObjects.ObiUretprobeMongoV2GetServerAndConnection,
		}},
		// all of these point to the same probe, we just use it to find start time and collection name
		"go.mongodb.org/mongo-driver/mongo.(*Collection).insert": {{
			Start: p.bpfObjects.ObiUprobeMongoOpInsert,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).insert": {{
			Start: p.bpfObjects.ObiUprobeMongoOpInsert,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).delete": {{
			Start: p.bpfObjects.ObiUprobeMongoOpDelete,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).delete": {{
			Start: p.bpfObjects.ObiUprobeMongoOpDelete,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).updateOrReplace": {{
			Start: p.bpfObjects.ObiUprobeMongoOpUpdateOrReplace,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).updateOrReplace": {{
			Start: p.bpfObjects.ObiUprobeMongoOpUpdateOrReplace,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).find": {{
			Start: p.bpfObjects.ObiUprobeMongoOpFind,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).find": {{
			Start: p.bpfObjects.ObiUprobeMongoOpFind,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).Find": {{
			Start: p.bpfObjects.ObiUprobeMongoOpFind,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).Find": {{
			Start: p.bpfObjects.ObiUprobeMongoOpFind,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).drop": {{
			Start: p.bpfObjects.ObiUprobeMongoOpDrop,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).drop": {{
			Start: p.bpfObjects.ObiUprobeMongoOpDrop,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).findAndModify": {{
			Start: p.bpfObjects.ObiUprobeMongoOpFindAndModify,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).findAndModify": {{
			Start: p.bpfObjects.ObiUprobeMongoOpFindAndModify,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).Aggregate": {{
			Start: p.bpfObjects.ObiUprobeMongoOpAggregate,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).Aggregate": {{
			Start: p.bpfObjects.ObiUprobeMongoOpAggregate,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).CountDocuments": {{
			Start: p.bpfObjects.ObiUprobeMongoOpCountDocuments,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).CountDocuments": {{
			Start: p.bpfObjects.ObiUprobeMongoOpCountDocuments,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).EstimatedDocumentCount": {{
			Start: p.bpfObjects.ObiUprobeMongoOpEstimatedDocumentCount,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).EstimatedDocumentCount": {{
			Start: p.bpfObjects.ObiUprobeMongoOpEstimatedDocumentCount,
		}},
		"go.mongodb.org/mongo-driver/mongo.(*Collection).Distinct": {{
			Start: p.bpfObjects.ObiUprobeMongoOpDistinct,
		}},
		"go.mongodb.org/mongo-driver/v2/mongo.(*Collection).Distinct": {{
			Start: p.bpfObjects.ObiUprobeMongoOpDistinct,
		}},
	}

	if p.runtimeMetricsEnabled {
		if p.goRuntimeHeapSnapshotProbeEnabled() {
			// Go 1.23+ heap statistics use a rotating ring. Collect at nextGen after GC
			// accounting and before the world restarts so the ring cannot rotate mid-read.
			m[goRuntimeMetricHeapSnapshotSymbol] = []*ebpfcommon.ProbeDesc{{
				Start: p.bpfObjects.ObiUprobeGoRuntimeMetrics,
			}}
		} else {
			// Older Go versions expose only the scalar metric set and may not contain
			// nextGen. Keep the gcMarkDone return probe for backward compatibility.
			m[goRuntimeMetricGCMarkDoneSymbol] = []*ebpfcommon.ProbeDesc{{
				End: p.bpfObjects.ObiUprobeGoRuntimeMetrics,
			}}
		}

		if p.goRuntimeGCGoalSourceEnabled() {
			m[goRuntimeMetricGCGoalSymbol] = []*ebpfcommon.ProbeDesc{{
				Start: p.bpfObjects.ObiUprobeGoRuntimeGcGoal,
			}}
		}
	}

	if p.goChannelLinkProbesEnabled() {
		m[goChannelLinkProbeSymbols[0]] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeRuntimeChansend1,
			End:   p.bpfObjects.ObiUprobeRuntimeChansend1Return,
		}}
		m[goChannelLinkProbeSymbols[1]] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeRuntimeChanrecv1,
			End:   p.bpfObjects.ObiUprobeRuntimeChanrecv1Return,
		}}
		m[goChannelLinkProbeSymbols[2]] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeRuntimeChanrecv2,
			End:   p.bpfObjects.ObiUprobeRuntimeChanrecv2Return,
		}}
	}

	// Track thread context when goroutines change state.
	if p.traceCtxMapEnabled {
		m["runtime.casgstatus"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeRuntimeCasgstatus,
		}}
	}

	// HTTP Header extraction
	// With bpf_loop, readMIMEHeader scans the buffered request headers on entry.
	// Following them across buffer refills needs a probe on every bufio fill in
	// the process, so it is only done when request headers are captured.
	// Otherwise we have a probe per header net/textproto.(*Reader).readContinuedLineSlice
	if p.supportsBPFLoop {
		var headerReturns *ebpf.Program
		if p.cfg != nil && (p.cfg.TrackRequestHeaders || p.cfg.ContextPropagation.IsEnabled()) {
			headerReturns = p.bpfObjects.ObiUprobeReadMimeHeaderReturns
			m["bufio.(*Reader).fill"] = []*ebpfcommon.ProbeDesc{{
				Start: p.bpfObjects.ObiUprobeHttp1ReaderFill,
			}}
		}
		m["net/textproto.readMIMEHeader"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeReadMimeHeader,
			End:   headerReturns,
		}}
		// old go versions
		m["net/textproto.(*Reader).ReadMIMEHeader"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeReadMimeHeader,
			End:   headerReturns,
		}}
	} else {
		m["net/textproto.(*Reader).readContinuedLineSlice"] = []*ebpfcommon.ProbeDesc{{
			End: p.bpfObjects.ObiUprobeReadContinuedLineSliceReturns,
		}}
	}

	// Route extraction
	if !p.disabledRouteHarvesting {
		// Go mux router
		m["net/http.(*ServeMux).findHandler"] = []*ebpfcommon.ProbeDesc{{
			End: p.bpfObjects.ObiUprobeFindHandlerRet,
		}}
		m["net/http.(*serveMux121).findHandler"] = []*ebpfcommon.ProbeDesc{{
			End: p.bpfObjects.ObiUprobeFindHandlerRet,
		}}
		// Gorilla mux router
		m["github.com/gorilla/mux.routeRegexpGroup.setMatch"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeMuxSetMatch,
		}}
		// Gin router
		m["github.com/gin-gonic/gin.(*node).getValue"] = []*ebpfcommon.ProbeDesc{{
			End: p.bpfObjects.ObiUprobeGinGetValueRet,
		}}
		// go-restful router
		m["github.com/emicklei/go-restful/v3.(*Route).wrapRequestResponse"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeRestfulRouteWrapRequestResponse,
		}}
		m["github.com/labstack/echo/v5.(*DefaultRouter).Route"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeEchoV5Route,
			End:   p.bpfObjects.ObiUprobeEchoV5RouteReturns,
		}}
		m["github.com/labstack/echo/v4.(*Router).Find"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeEchoV4Find,
			End:   p.bpfObjects.ObiUprobeEchoV4FindReturns,
		}}
	}

	if p.headerPropagationEnabled() {
		m["net/http.Header.writeSubset"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeWriteSubset,        // http 1.x context propagation
			End:   p.bpfObjects.ObiUprobeWriteSubsetReturns, // inject only if no traceparent present
		}}
		m["golang.org/x/net/http2.(*Framer).WriteHeaders"] = []*ebpfcommon.ProbeDesc{
			{ // http2 context propagation
				Start: p.bpfObjects.ObiUprobeGolangHttp2FramerWriteHeaders,
				End:   p.bpfObjects.ObiUprobeHttp2FramerWriteHeadersReturns,
			},
			{ // for grpc
				Start: p.bpfObjects.ObiUprobeGrpcFramerWriteHeaders,
				End:   p.bpfObjects.ObiUprobeGrpcFramerWriteHeadersReturns,
			},
		}
		m["golang.org/x/net/http2.(*Framer).WriteContinuation"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeH2FramerWriteContinuation,
			End:   p.bpfObjects.ObiUprobeH2FramerWriteContinuationReturns,
		}}
		m["net/http.(*http2Framer).WriteHeaders"] = []*ebpfcommon.ProbeDesc{{ // http2 context propagation
			Start: p.bpfObjects.ObiUprobeNetHttp2FramerWriteHeaders,
			End:   p.bpfObjects.ObiUprobeHttp2FramerWriteHeadersReturns,
		}}
		m["net/http/internal/http2.(*Framer).WriteHeaders"] = []*ebpfcommon.ProbeDesc{{
			Start: p.bpfObjects.ObiUprobeNetHttp2FramerWriteHeaders,
			End:   p.bpfObjects.ObiUprobeHttp2FramerWriteHeadersReturns,
		}}
		// Bridges request state to the version-specific loopyWriter ownership
		// probe selected atomically below.
		m["google.golang.org/grpc/internal/transport.(*http2Client).createHeaderFields"] = []*ebpfcommon.ProbeDesc{{
			End: p.bpfObjects.ObiUprobeGrpcHttp2ClientCreateHeaderFieldsReturns,
		}}
	}

	return m
}

func (p *Tracer) GoProbeGroups() []ebpfcommon.GoProbeGroup {
	groups := p.goExceptionProbeGroups()
	if p.headerPropagationEnabled() {
		groups = append(groups, p.goH2OwnershipProbeGroups()...)
		groups = append(groups,
			ebpfcommon.GoProbeGroup{
				Name: "go_http2_xnet_preflush",
				RequiresAll: []string{
					goHTTP2FlushProbeSymbols[0],
					"golang.org/x/net/http2.(*ClientConn).writeHeaders",
				},
				Probes: []ebpfcommon.GoProbe{
					{
						Symbol: goHTTP2FlushProbeSymbols[0],
						Probe: &ebpfcommon.ProbeDesc{
							Start:       p.bpfObjects.ObiUprobeHttp2FramerReservePadding,
							UsePadStart: true,
						},
					},
					{
						Symbol:     goHTTP2FlushProbeSymbols[2],
						CalledFrom: goHTTP2FlushProbeSymbols[0],
						Probe: &ebpfcommon.ProbeDesc{
							Start: p.bpfObjects.ObiUprobeHttp2FramerEndWrite,
						},
					},
				},
			},
			ebpfcommon.GoProbeGroup{
				Name: "go_http2_stdlib_preflush",
				RequiresAll: []string{
					goHTTP2FlushProbeSymbols[3],
					"net/http.(*http2ClientConn).writeHeaders",
				},
				Probes: []ebpfcommon.GoProbe{
					{
						Symbol: goHTTP2FlushProbeSymbols[3],
						Probe: &ebpfcommon.ProbeDesc{
							Start:       p.bpfObjects.ObiUprobeHttp2FramerReservePaddingVendored,
							UsePadStart: true,
						},
					},
					{
						Symbol: goHTTP2FlushProbeSymbols[4],
						Probe: &ebpfcommon.ProbeDesc{
							Start: p.bpfObjects.ObiUprobeHttp2FramerWriteContinuation,
							End:   p.bpfObjects.ObiUprobeHttp2FramerWriteHeadersReturns,
						},
					},
					{
						Symbol:     goHTTP2FlushProbeSymbols[5],
						CalledFrom: goHTTP2FlushProbeSymbols[3],
						Probe: &ebpfcommon.ProbeDesc{
							Start: p.bpfObjects.ObiUprobeHttp2FramerEndWrite,
						},
					},
				},
			},
			ebpfcommon.GoProbeGroup{
				Name: "go_http2_internal_preflush",
				RequiresAll: []string{
					goHTTP2FlushProbeSymbols[6],
					"net/http/internal/http2.(*ClientConn).writeHeaders",
				},
				Probes: []ebpfcommon.GoProbe{
					{
						Symbol: goHTTP2FlushProbeSymbols[6],
						Probe: &ebpfcommon.ProbeDesc{
							Start:       p.bpfObjects.ObiUprobeHttp2FramerReservePaddingVendored,
							UsePadStart: true,
						},
					},
					{
						Symbol: goHTTP2FlushProbeSymbols[7],
						Probe: &ebpfcommon.ProbeDesc{
							Start: p.bpfObjects.ObiUprobeHttp2FramerWriteContinuation,
							End:   p.bpfObjects.ObiUprobeHttp2FramerWriteHeadersReturns,
						},
					},
					{
						Symbol:     goHTTP2FlushProbeSymbols[8],
						CalledFrom: goHTTP2FlushProbeSymbols[6],
						Probe: &ebpfcommon.ProbeDesc{
							Start: p.bpfObjects.ObiUprobeHttp2FramerEndWrite,
						},
					},
				},
			},
		)
	}

	if p.goAutoSDKActivationProbesEnabled() {
		groups = append(groups, ebpfcommon.GoProbeGroup{
			Name:        "go_auto_sdk_activation",
			RequiresAll: append([]string(nil), goAutoSDKActivationPrerequisiteSymbols...),
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goAutoSDKActivationProbeSymbols[0],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeAutoSdkTracerStart,
					},
				},
				{
					Symbol: goAutoSDKActivationProbeSymbols[1],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeAutoSdkContextWithValue,
					},
				},
				{
					Symbol: goAutoSDKActivationProbeSymbols[2],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeAutoSdkSpanEnded,
					},
				},
				{
					Symbol: goAutoSDKActivationProbeSymbols[3],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeTracerNewSpan,
					},
					ProcessScoped: true,
				},
			},
		})
	}

	if p.currentBinary.Ino != 0 && p.embeddedSDKActivationByExecutable[p.currentBinary] &&
		p.supportsContextPropagation() {
		groups = append(groups, ebpfcommon.GoProbeGroup{
			Name: "go_embedded_sdk_activation",
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: embeddedSDKActivationProbeSymbols[0],
					Probe:  &ebpfcommon.ProbeDesc{Start: p.bpfObjects.ObiUprobeEmbeddedSdkTracerStart},
				},
				{
					Symbol: embeddedSDKActivationProbeSymbols[1],
					Probe:  &ebpfcommon.ProbeDesc{Start: p.bpfObjects.ObiUprobeAutoSdkContextWithValue},
				},
				{
					Symbol: embeddedSDKActivationProbeSymbols[2],
					Probe:  &ebpfcommon.ProbeDesc{Start: p.bpfObjects.ObiUprobeAutoSdkSpanEnded},
				},
				{
					Symbol:        embeddedSDKActivationProbeSymbols[3],
					Probe:         &ebpfcommon.ProbeDesc{Start: p.bpfObjects.ObiUprobeEmbeddedTracerProvider},
					ProcessScoped: true,
				},
			},
		})
	}

	return groups
}

func (p *Tracer) goH2OwnershipProbeGroups() []ebpfcommon.GoProbeGroup {
	return []ebpfcommon.GoProbeGroup{
		{
			Name:        "go_http2_xnet_current_ownership",
			RequiresAll: []string{"golang.org/x/net/http2.(*ClientConn).writeHeaders"},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[0],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeaders,
						End:   p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeadersReturns,
					},
				},
				{
					Symbol: goH2OwnershipProbeSymbols[1],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientConnWriteHeader,
					},
				},
			},
		},
		{
			Name:        "go_http2_stdlib_current_ownership",
			RequiresAll: []string{"net/http.(*http2ClientConn).writeHeaders"},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[2],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeaders,
						End:   p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeadersReturns,
					},
				},
				{
					Symbol: goH2OwnershipProbeSymbols[3],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientConnWriteHeader,
					},
				},
			},
		},
		{
			Name:        "go_http2_stdlib_go127_ownership",
			RequiresAll: []string{"net/http/internal/http2.(*ClientConn).writeHeaders"},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[4],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeaders,
						End:   p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeadersReturns,
					},
				},
				{
					Symbol: goH2OwnershipProbeSymbols[5],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientConnWriteHeader,
					},
				},
			},
		},
		{
			Name:        "go_http2_xnet_legacy_ownership",
			RequiresAll: []string{"golang.org/x/net/http2.(*ClientConn).writeHeaders"},
			RequiresAny: []string{
				"golang.org/x/net/http2.(*ClientConn).RoundTrip",
				"golang.org/x/net/http2.(*ClientConn).roundTrip",
			},
			ConflictsAny: []string{"golang.org/x/net/http2.(*clientStream).encodeAndWriteHeaders"},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[6],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeaders,
					},
				},
				{
					Symbol: goH2OwnershipProbeSymbols[1],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientConnWriteHeader,
					},
				},
			},
		},
		{
			Name:        "go_http2_stdlib_legacy_ownership",
			RequiresAll: []string{"net/http.(*http2ClientConn).writeHeaders"},
			RequiresAny: []string{
				"net/http.(*http2ClientConn).RoundTrip",
				"net/http.(*http2ClientConn).roundTrip",
			},
			ConflictsAny: []string{"net/http.(*http2clientStream).encodeAndWriteHeaders"},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[7],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientStreamEncodeAndWriteHeaders,
					},
				},
				{
					Symbol: goH2OwnershipProbeSymbols[3],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeHttp2ClientConnWriteHeader,
					},
				},
			},
		},
		{
			Name: "go_grpc_current_ownership",
			RequiresAll: []string{
				"google.golang.org/grpc/internal/transport.(*http2Client).NewStream",
				"google.golang.org/grpc/internal/transport.(*http2Client).createHeaderFields",
				"golang.org/x/net/http2.(*Framer).WriteHeaders",
			},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[8],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeGrpcLoopyWriterClientHeaderHandler,
						End:   p.bpfObjects.ObiUprobeGrpcLoopyWriterClientHeaderHandlerReturns,
					},
				},
			},
		},
		{
			Name: "go_grpc_legacy_ownership",
			RequiresAll: []string{
				"google.golang.org/grpc/internal/transport.(*http2Client).NewStream",
				"google.golang.org/grpc/internal/transport.(*http2Client).createHeaderFields",
				"golang.org/x/net/http2.(*Framer).WriteHeaders",
			},
			ConflictsAny: []string{
				"google.golang.org/grpc/internal/transport.(*loopyWriter).clientHeaderHandler",
			},
			Probes: []ebpfcommon.GoProbe{
				{
					Symbol: goH2OwnershipProbeSymbols[9],
					Probe: &ebpfcommon.ProbeDesc{
						Start: p.bpfObjects.ObiUprobeGrpcLoopyWriterOriginateStream,
						End:   p.bpfObjects.ObiUprobeGrpcLoopyWriterClientHeaderHandlerReturns,
					},
				},
			},
		},
	}
}

func (p *Tracer) goAutoSDKActivationProbesEnabled() bool {
	if p == nil || p.currentBinary.Ino == 0 {
		return false
	}

	return p.goAutoSDKActivationByExecutable[p.currentBinary] && p.supportsContextPropagation()
}

func (p *Tracer) goChannelLinkProbesEnabled() bool {
	if p == nil || p.currentBinary.Ino == 0 {
		return false
	}
	// channel links are only visible in traces
	if !p.traceOutputEnabled || (p.cfg != nil && p.cfg.DisableGoChannelLinks) {
		return false
	}

	return p.goChannelOffsetsByExecutable[p.currentBinary]
}

func (p *Tracer) goRuntimeHeapSnapshotProbeEnabled() bool {
	if p == nil || p.currentBinary.Ino == 0 {
		return false
	}

	return p.goRuntimeMetricMaskByExecutable[p.currentBinary]&goRuntimeMetricHeapSnapshotMask != 0
}

func (p *Tracer) goRuntimeGCGoalSourceEnabled() bool {
	if p == nil || p.currentBinary.Ino == 0 {
		return false
	}
	return p.goRuntimeGCGoalSourceByExecutable[p.currentBinary] ==
		goRuntimeGCGoalSourcePaceScavengerArgument
}

func (p *Tracer) KProbes() map[string]ebpfcommon.ProbeDesc {
	return map[string]ebpfcommon.ProbeDesc{
		"uprobe_register": {Start: p.bpfObjects.ObiCaptureGoExecutableIdentity},
	}
}

func (p *Tracer) UProbes() map[string]map[string][]*ebpfcommon.ProbeDesc {
	return nil
}

func (p *Tracer) USDTProbes() map[string][]*ebpfcommon.USDTProbeDesc {
	return nil
}

func (p *Tracer) Tracepoints() map[string]ebpfcommon.ProbeDesc {
	return nil
}

func (p *Tracer) SocketFilters() []*ebpf.Program {
	return nil
}

func (p *Tracer) SockMsgs() []ebpfcommon.SockMsg { return nil }

func (p *Tracer) SockOps() []ebpfcommon.SockOps { return nil }

func (p *Tracer) Iters() []*ebpfcommon.Iter { return nil }

func (p *Tracer) Tracing() []*ebpfcommon.Tracing { return nil }

func (p *Tracer) RecordInstrumentedLib(_ uint64, _ []io.Closer) {}

func (p *Tracer) AddInstrumentedLibRef(_ uint64) {}

func (p *Tracer) UnlinkInstrumentedLib(_ uint64) {}

func (p *Tracer) AlreadyInstrumentedLib(_ uint64) bool {
	return false
}

func (p *Tracer) Run(ctx context.Context, ebpfEventContext *ebpfcommon.EBPFEventContext, eventsChan *msg.Queue[[]request.Span]) {
	defer p.closeExceptionResources()
	parseContext := ebpfEventContext.NewParseContext(p.cfg, eventsChan, p.pidsFilter)
	defer parseContext.Close()
	defer func() {
		_ = p.closeAllGoAutoSDKActivationLinks()
	}()

	p.SetEventContext(ebpfEventContext)
	p.readExceptionEvents(ctx, ebpfEventContext)

	if !p.traceCtxMapEnabled {
		ebpfconvenience.DrainTraceContextMap[BpfObiCtxInfoT](p.log, p.bpfObjects.TracesCtxV1)
	}

	ebpfcommon.SharedRingbufWithDrainContext(
		ebpfEventContext,
		p.cfg,
		p.shutdownTimeout,
		p.bpfObjects.Events,
		func(drainCtx context.Context, record *ringbuf.Record) (request.Span, bool, error) {
			if handled, err := ebpfEventContext.HandleInternalEvent(record); handled {
				return request.Span{}, true, err
			}
			if handled, err := ebpfcommon.HandleRuntimeMetricsRecord(drainCtx, ebpfEventContext, record, p.pidsFilter, p.log); handled {
				return request.Span{}, true, err
			}
			s, ignore, err := ebpfcommon.ReadBPFTraceAsSpan(parseContext, p.cfg, record, p.pidsFilter)
			if !ignore && err == nil && !s.IsValid() {
				return s, true, nil
			}
			return s, ignore, err
		},
		p.pidsFilter.Filter,
		slog.With("component", "ringbuf.Tracer"),
		p.metrics,
	)(ctx, append(p.closers, &p.bpfObjects), eventsChan)
}

func (p *Tracer) SetEventContext(eventContext *ebpfcommon.EBPFEventContext) {
	eventContext.RegisterInternalEventHandler(
		ebpfcommon.EventTypeGoAutoActivated,
		func(record *ringbuf.Record) error {
			_, err := p.handleGoAutoSDKActivationEvent(record)
			return err
		},
	)
}

func (p *Tracer) Capabilities() ebpfcommon.TracerCapability { return 0 }

func (p *Tracer) Required() bool {
	return true
}
