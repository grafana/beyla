// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/vishvananda/netlink"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	jvmruntime "go.opentelemetry.io/obi/pkg/appolly/app/runtime"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	"go.opentelemetry.io/obi/pkg/exceptions"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/netns"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ifaces"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -target $BPF_TARGETS Bpf ../../../../bpf/generictracer/generictracer.c -- -I../../../../bpf

type Tracer struct {
	pidsFilter         ebpfcommon.ServiceFilter
	cfg                *obi.Config
	metrics            imetrics.Reporter
	traceCtxMapEnabled bool
	bpfObjects         BpfObjects
	closers            []io.Closer
	log                *slog.Logger
	qdiscs             map[ifaces.Interface]*netlink.GenericQdisc
	egressFilters      map[ifaces.Interface]*netlink.BpfFilter
	ingressFilters     map[ifaces.Interface]*netlink.BpfFilter
	instrumentedLibs   ebpfcommon.InstrumentedLibsT
	libsMux            sync.Mutex
	jvmGenerations     sync.Map
	iters              []*ebpfcommon.Iter
	iterMu             sync.Mutex
	// serializes the valid_pids and iterator updates with closing the BPF objects
	pidsMu     sync.Mutex
	pidsClosed bool
	// the valid_pids words as last written to the BPF map
	validPids        ebpfcommon.PIDBitmap
	pidSamplers      ebpfcommon.PIDSamplers
	jobTracePIDs     ebpfcommon.JobTracePIDs
	seenNetns        *expirable.LRU[uint64, struct{}]
	eventCtx         *ebpfcommon.EBPFEventContext
	jvmUSDTManager   ebpfcommon.USDTSpecManager
	pythonRuntime    *pythonRuntimeController
	rustRuntime      *rustController
	rustOffHint      sync.Once
	pythonExceptions *pythonExceptionController
}

func tlog() *slog.Logger {
	return slog.With("component", "generic.Tracer")
}

const (
	seenNetnsCacheLen = 1024
	seenNetnsTTL      = 5 * time.Minute

	validPidsWords = ebpfcommon.PIDBitmapWords
)

func New(pidFilter ebpfcommon.ServiceFilter, cfg *obi.Config, metrics imetrics.Reporter) *Tracer {
	tracer := &Tracer{
		log:                tlog(),
		cfg:                cfg,
		traceCtxMapEnabled: cfg.PopulateTraceContext(),
		metrics:            metrics,
		pidsFilter:         pidFilter,
		qdiscs:             map[ifaces.Interface]*netlink.GenericQdisc{},
		egressFilters:      map[ifaces.Interface]*netlink.BpfFilter{},
		ingressFilters:     map[ifaces.Interface]*netlink.BpfFilter{},
		instrumentedLibs:   make(ebpfcommon.InstrumentedLibsT),
		libsMux:            sync.Mutex{},
		iters:              []*ebpfcommon.Iter{},
		seenNetns:          expirable.NewLRU[uint64, struct{}](seenNetnsCacheLen, nil, seenNetnsTTL),
	}
	tracer.pythonRuntime = newPythonRuntimeController(tracer)
	tracer.rustRuntime = newRustController(tracer)
	tracer.pythonExceptions = newPythonExceptionController(tracer)
	return tracer
}

// validateValidPidsMap ensures the loaded map matches the index space written
// by rebuildValidPids: a smaller map has no words for the highest pids, which
// valid_pid() then rejects.
func (p *Tracer) validateValidPidsMap() error {
	if got := p.bpfObjects.ValidPids.MaxEntries(); got != validPidsWords {
		return fmt.Errorf(
			"valid_pids BPF map holds %d entries, expected %d: BPF and userspace PID filter constants have diverged",
			got, validPidsWords)
	}

	return nil
}

func (p *Tracer) rebuildValidPids() error {
	if p.bpfObjects.ValidPids == nil {
		return nil
	}

	_, err := p.validPids.Rebuild(p.bpfObjects.ValidPids, p.pidsFilter, ebpfcommon.PIDTypeKProbes, p.log)
	return err
}

func (p *Tracer) AllowPID(pid app.PID, ns uint32, fi *exec.FileInfo) {
	if generation := ensureJVMRuntimeMetricGeneration(fi); generation != 0 {
		p.jvmGenerations.Store(pid, generation)
	}

	serviceSource := fi
	if source := fi.RuntimeMetricServiceSource(); source != nil {
		serviceSource = source
	}
	p.pidsFilter.AllowPID(pid, ns, serviceSource, ebpfcommon.PIDTypeKProbes)
	if p.rustRuntime != nil {
		p.rustRuntime.allow(pid, fi)
	} else if fi.SDKLanguage() == svc.InstrumentableRust {
		p.rustOffHint.Do(func() {
			p.log.Info("Rust Tokio task tracking is off; enable it with capture.runtimes.rust.enabled (Config v2)", "pid", pid)
		})
	}
	if p.pythonRuntime != nil {
		p.pythonRuntime.allow(pid, ns, fi, serviceSource)
	}
	p.pythonExceptions.allow(pid, serviceSource)

	p.pidsMu.Lock()
	defer p.pidsMu.Unlock()
	if p.pidsClosed {
		return
	}
	p.writePIDSampler(pid, ns, serviceSource)
	p.writeJobTracePID(pid, ns, serviceSource)
	if err := p.rebuildValidPids(); err != nil {
		p.log.Error("rebuilding the BPF PID filter", "error", err)
		return
	}

	p.runItersForPID(pid)
}

func (p *Tracer) writePIDSampler(pid app.PID, ns uint32, fi *exec.FileInfo) {
	if p.bpfObjects.PidSamplers == nil {
		return
	}

	err := p.pidSamplers.Write(p.bpfObjects.PidSamplers, pid, ns, fi.ServiceAttrs().SamplerConfig, &p.cfg.Traces.SamplerConfig)
	if err != nil {
		p.log.Error("setting the process sampler in eBPF", "pid", pid, "error", err)
	}
}

func (p *Tracer) UpdatePIDSampler(pid app.PID, ns uint32, fi *exec.FileInfo) {
	p.pidsMu.Lock()
	defer p.pidsMu.Unlock()
	if !p.pidsClosed {
		p.writePIDSampler(pid, ns, fi)
	}
}

func (p *Tracer) writeJobTracePID(pid app.PID, ns uint32, fi *exec.FileInfo) {
	if p.bpfObjects.JobTracePids == nil {
		return
	}

	if err := p.jobTracePIDs.Write(p.bpfObjects.JobTracePids, pid, ns, fi.ServiceAttrs().JobTraces); err != nil {
		p.log.Error("marking the process for job traces in eBPF", "pid", pid, "error", err)
	}
}

func ensureJVMRuntimeMetricGeneration(fi *exec.FileInfo) uint64 {
	if fi.ServiceAttrs().SDKLanguage != svc.InstrumentableJava {
		return 0
	}
	if fi.RuntimeMetricGeneration(fi.Pid()) == 0 {
		fi.SetRuntimeMetricGeneration(fi.Pid(), ebpfcommon.NewRuntimeMetricGeneration())
	}
	return fi.RuntimeMetricGeneration(fi.Pid())
}

func (p *Tracer) BlockPID(pid app.PID, ns uint32) {
	if p.rustRuntime != nil {
		p.rustRuntime.block(pid, nil)
	}
	p.jvmGenerations.Delete(pid)
	p.pythonExceptions.block(pid)
	p.pidsFilter.BlockPID(pid, ns)

	p.pidsMu.Lock()
	defer p.pidsMu.Unlock()
	if p.pidsClosed {
		return
	}

	if p.bpfObjects.PidSamplers != nil {
		if err := p.pidSamplers.Delete(p.bpfObjects.PidSamplers, pid); err != nil {
			p.log.Error("removing the process sampler from eBPF", "pid", pid, "error", err)
		}
	}

	if p.bpfObjects.JobTracePids != nil {
		if err := p.jobTracePIDs.Delete(p.bpfObjects.JobTracePids, pid); err != nil {
			p.log.Error("removing the process from job traces in eBPF", "pid", pid, "error", err)
		}
	}

	if err := p.rebuildValidPids(); err != nil {
		p.log.Error("rebuilding the BPF PID filter", "error", err)
	}
}

// BlockPIDLifecycle removes Python state only for the matching process lifecycle.
func (p *Tracer) BlockPIDLifecycle(pid app.PID, ns uint32, lifecycle *exec.FileInfo) {
	if p.pythonRuntime != nil {
		p.pythonRuntime.block(pid, ns, lifecycle)
	}
	p.BlockPID(pid, ns)
}

func (p *Tracer) LoadSpecs() ([]*ebpfcommon.SpecBundle, error) {
	if p.cfg.EBPF.TrackRequestHeaders ||
		p.cfg.EBPF.ContextPropagation.IsEnabled() {
		p.log.Info("Enabling trace information parsing", "bpf_loop_enabled", ebpfcommon.SupportsEBPFLoops(p.log, p.cfg.EBPF.OverrideBPFLoopEnabled))
	}

	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("can't load bpf collection from reader: %w", err)
	}

	ebpfcommon.FixupSpec(spec, p.cfg.EBPF.OverrideBPFLoopEnabled)
	if !p.exceptionsEnabled() {
		ebpfcommon.ShrinkPythonExceptionMaps(spec)
	}
	if !p.cfg.Rust.Enabled {
		ebpfcommon.ShrinkRustMaps(spec)
	}
	if !ebpfcommon.SupportsJavaHTTP1ReservationCleanup() {
		ebpfcommon.DisableJavaHTTP1Atomics(spec)
	}

	return []*ebpfcommon.SpecBundle{{Spec: spec, Objects: &p.bpfObjects, Constants: p.constants(ebpfconvenience.ScaledMaxEntries(spec.Maps[BpfMapEvents], p.cfg.EBPF.MapsConfig.GlobalScaleFactor))}}, nil
}

func (p *Tracer) constants(eventsRingBufSize uint32) map[string]any {
	m := make(map[string]any, 2)

	m["wakeup_data_bytes"] = ebpfcommon.WakeupDataBytes(p.cfg.EBPF.WakeupLen, unsafe.Sizeof(ebpfcommon.BPFHTTPInfo{}), eventsRingBufSize)
	m["ringbuf_metrics_enabled"] = p.metrics != nil && !imetrics.IsBuiltinNoopReporter(p.metrics) && p.metrics.BpfInternalMetricsScrapeInterval() > 0

	// The eBPF side does some basic filtering of events that do not belong to
	// processes which we monitor. We filter more accurately in the userspace, but
	// for performance reasons we enable the PID based filtering in eBPF.
	// This must match the PIDsFilter in pkg/ebpf/common/pids.go, otherwise we
	// get partial events in userspace.
	if p.cfg.Discovery.BPFPidFilterOff {
		m["filter_pids"] = int32(0)
	} else {
		m["filter_pids"] = int32(1)
	}
	maps.Copy(m, ebpfcommon.PIDFilterConstants())

	if p.cfg.EBPF.TrackRequestHeaders ||
		p.cfg.EBPF.ContextPropagation.IsEnabled() {
		m["capture_header_buffer"] = int32(1)
	} else {
		m["capture_header_buffer"] = int32(0)
	}

	if p.cfg.EBPF.HighRequestVolume {
		m["high_request_volume"] = uint32(1)
	} else {
		m["high_request_volume"] = uint32(0)
	}

	if p.cfg.EBPF.DisableBlackBoxCP {
		m["disable_black_box_cp"] = uint32(1)
	} else {
		m["disable_black_box_cp"] = uint32(0)
	}

	// gates the bpf_loop paths; unset it defaults to false and const-DCE drops them
	m["g_bpf_loop_enabled"] = ebpfcommon.SupportsEBPFLoops(p.log, p.cfg.EBPF.OverrideBPFLoopEnabled)

	m["http_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.HTTP
	m["tcp_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.TCP
	m["mysql_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.MySQL
	m["kafka_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.Kafka
	m["postgres_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.Postgres
	m["mssql_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.MSSQL
	m["aerospike_max_captured_bytes"] = p.cfg.EBPF.BufferSizes.Aerospike

	m["max_transaction_time"] = uint64(p.cfg.EBPF.MaxTransactionTime.Nanoseconds())

	m["g_bpf_debug"] = p.cfg.EBPF.BpfDebug
	m["g_bpf_traceparent_enabled"] = p.cfg.EBPF.TrackRequestHeaders || p.cfg.EBPF.ContextPropagation.IsEnabled()
	m["g_bpf_header_propagation"] = p.cfg.EBPF.ContextPropagation.HasHeaders()
	canWriteHeaders := p.cfg.EBPF.ContextPropagation.HasHeaders() && !ebpfcommon.IntegrityModeOverride &&
		ebpfcommon.SupportsContextPropagationWithProbe(p.log)
	m["g_bpf_probe_write_user_enabled"] = canWriteHeaders
	m["g_bpf_java_http1_enabled"] = p.cfg.EBPF.ContextPropagation.HasHeaders() && ebpfcommon.SupportsJavaHTTP1Propagation(p.log)
	m["jvm_sampling_interval_ns"] = uint64(0)
	if p.cfg.AppRuntimeMetricsEnabled() {
		m["jvm_sampling_interval_ns"] = uint64(p.cfg.JVMRuntimeMetrics.SamplingInterval.Nanoseconds())
	}
	m["g_exceptions_enabled"] = p.exceptionsEnabled()
	m["g_job_traces_enabled"] = p.cfg.JobTracesEnabled()
	m["nodejs_runtime_metrics_enabled"] = uint64(0)
	if p.cfg.AppRuntimeMetricsEnabled() {
		m["nodejs_runtime_metrics_enabled"] = uint64(1)
	}

	m["g_traces_ctx_v1_enabled"] = p.traceCtxMapEnabled

	return m
}

func (p *Tracer) RegisterOffsets(_ *exec.FileInfo, _ *goexec.Offsets) {}

func (p *Tracer) ProcessBinary(_ *exec.FileInfo) {}

func (p *Tracer) AddCloser(c ...io.Closer) {
	p.closers = append(p.closers, c...)
}

// Close waits for an in-flight PID update and rejects the later ones before closing what they write
func (p *Tracer) Close() error {
	if p.rustRuntime != nil {
		_ = p.rustRuntime.Close()
	}
	p.pidsMu.Lock()
	p.pidsClosed = true
	p.pidsMu.Unlock()

	return ebpfcommon.CloseResources(append(p.closers, &p.bpfObjects)...)
}

func (p *Tracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc {
	return nil
}

func (p *Tracer) KProbes() map[string]ebpfcommon.ProbeDesc {
	kp := map[string]ebpfcommon.ProbeDesc{
		// Both sys accept probes use the same kretprobe.
		// We could tap into __sys_accept4, but we might be more prone to
		// issues with the internal kernel code changing.
		"sys_accept": {
			Required: true,
			End:      p.bpfObjects.ObiKretprobeSysAccept4,
		},
		"sys_accept4": {
			Required: true,
			End:      p.bpfObjects.ObiKretprobeSysAccept4,
		},
		"security_socket_accept": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeSecuritySocketAccept,
		},
		// Tracking of HTTP client calls, by tapping into connect
		"sys_connect": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeSysConnect,
			End:      p.bpfObjects.ObiKretprobeSysConnect,
		},
		"sock_recvmsg": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeSockRecvmsg,
			End:      p.bpfObjects.ObiKretprobeSockRecvmsg,
		},
		"tcp_connect": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeTcpConnect,
		},
		"udp_sendmsg": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeUdpSendmsg,
			End:      p.bpfObjects.ObiKretprobeUdpSendmsg,
		},
		// Not required: without it the unconnected DNS state still expires on its
		// own, so a kernel where this symbol is unavailable loses the lifetime
		// bound rather than the whole tracer.
		"udp_destroy_sock": {
			Required: false,
			Start:    p.bpfObjects.ObiKprobeUdpDestroySock,
		},
		"tcp_close": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeTcpClose,
		},
		"sock_def_error_report": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeSockDefErrorReport,
		},
		"tcp_sendmsg": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeTcpSendmsg,
			End:      p.bpfObjects.ObiKretprobeTcpSendmsg,
		},
		// Reading more than 160 bytes
		"tcp_recvmsg": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeTcpRecvmsg,
			End:      p.bpfObjects.ObiKretprobeTcpRecvmsg,
		},
		"tcp_cleanup_rbuf": {
			Start: p.bpfObjects.ObiKprobeTcpCleanupRbuf, // this kprobe runs the same code as recvmsg return, we use it because kretprobes can be unreliable.
		},
		"sys_clone": {
			Required: true,
			End:      p.bpfObjects.ObiKretprobeSysClone,
		},
		"sys_clone3": {
			Required: false,
			End:      p.bpfObjects.ObiKretprobeSysClone,
		},
		"sys_exit": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeSysExit,
		},
		"wake_up_new_task": {
			Start: p.bpfObjects.ObiKprobeWakeUpNewTask,
		},
		"setup_new_exec": {
			Start: p.bpfObjects.ObiKprobeSetupNewExec,
		},
		"unix_stream_recvmsg": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeUnixStreamRecvmsg,
			End:      p.bpfObjects.ObiKretprobeUnixStreamRecvmsg,
		},
		"unix_stream_sendmsg": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeUnixStreamSendmsg,
			End:      p.bpfObjects.ObiKretprobeUnixStreamSendmsg,
		},
		"inet_csk_listen_stop": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeInetCskListenStop,
		},
		"sys_ioctl": {
			Required: true,
			Start:    p.bpfObjects.ObiKprobeSysIoctl,
		},
	}

	if p.cfg.EBPF.ContextPropagation.IsEnabled() {
		// tcp_rate_check_app_limited and tcp_sendmsg_fastopen are backup
		// for tcp_sendmsg_locked which doesn't fire on certain kernels
		// if sk_msg is attached.
		kp["tcp_rate_check_app_limited"] = ebpfcommon.ProbeDesc{
			Required: false,
			Start:    p.bpfObjects.ObiKprobeTcpRateCheckAppLimited,
		}
		kp["tcp_sendmsg_fastopen"] = ebpfcommon.ProbeDesc{
			Required: false,
			Start:    p.bpfObjects.ObiKprobeTcpRateCheckAppLimited,
		}
	}

	return kp
}

func (p *Tracer) Tracepoints() map[string]ebpfcommon.ProbeDesc {
	return map[string]ebpfcommon.ProbeDesc{
		"sched/sched_process_exit": {
			Required: false,
			Start:    p.bpfObjects.ObiTpSchedProcessExit,
		},
	}
}

func (p *Tracer) UProbes() map[string]map[string][]*ebpfcommon.ProbeDesc {
	m := map[string]map[string][]*ebpfcommon.ProbeDesc{
		"libssl.so": {
			"SSL_read": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslRead,
				End:      p.bpfObjects.ObiUretprobeSslRead,
			}},
			"SSL_write": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslWrite,
				End:      p.bpfObjects.ObiUretprobeSslWrite,
			}},
			"SSL_read_ex": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslReadEx,
				End:      p.bpfObjects.ObiUretprobeSslReadEx,
			}},
			"SSL_write_ex2": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslWriteEx2,
				End:      p.bpfObjects.ObiUretprobeSslWriteEx2,
			}},
			"SSL_write_ex": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslWriteEx,
				End:      p.bpfObjects.ObiUretprobeSslWriteEx,
			}},
			"SSL_shutdown": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslShutdown,
			}},
			"SSL_set_bio": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslSetBio,
			}},
			"SSL_free": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslFree,
			}},
		},
		// BIO_write is a libcrypto symbol. A process that links libssl and
		// libcrypto separately, as CPython does, resolves it from its own
		// object, so it gets its own key here. Statically linked runtimes such
		// as node resolve both keys to the executable and are grouped into a
		// single attachment by inode.
		"libcrypto.so": {
			"BIO_write": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeBioWrite,
			}},
		},
		"libSystem.Security.Cryptography.Native.OpenSsl.so": {
			"CryptoNative_SslRead": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslRead,
				End:      p.bpfObjects.ObiUretprobeSslRead,
			}},
			"CryptoNative_SslWrite": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslWrite,
				End:      p.bpfObjects.ObiUretprobeSslWrite,
			}},
			"CryptoNative_SslShutdown": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeSslShutdown,
			}},
		},
		"nginx": {
			"ngx_http_upstream_init": {{ // on upstream dispatch
				Required: false,
				Start:    p.bpfObjects.ObiNgxHttpUpstreamInit,
			}},
			"ngx_event_connect_peer": {{
				Required: false,
				End:      p.bpfObjects.ObiNgxEventConnectPeerRet,
			}},
		},
		"node": {
			"uv_fs_access": {{
				Required: false,
				Start:    p.bpfObjects.ObiUvFsAccess,
			}},
		},
		"libuv.so": {
			"uv_fs_access": {{
				Required: false,
				Start:    p.bpfObjects.ObiUvFsAccess,
			}},
		},
		// Puma request-to-worker correlation. Both symbols are hot in any Ruby
		// process, so attach only where the correlation can work: Ruby 4.0
		// stopped routing Class#new through rb_obj_call_init_kw, and outside
		// Puma it never fires at all (see uprobeLibraryPrerequisites).
		"libruby[< 4.0]": {
			"rb_ary_shift": {{
				Required: false,
				Start:    p.bpfObjects.ObiRbAryShift,
			}},
			"rb_obj_call_init_kw": {{
				Required: false,
				Start:    p.bpfObjects.ObiRbObjCallInitKw,
			}},
		},
		"libruby[>= 4.0]": {
			"rb_ary_shift": {{
				Required: false,
				Start:    p.bpfObjects.ObiRbAryShift,
			}},
			"rb_obj_alloc": {{
				Required: false,
				End:      p.bpfObjects.ObiRbObjAllocRet,
			}},
		},
		"libpython3.": {
			"context_new_empty": {{
				Required: false,
				End:      p.bpfObjects.ObiUprobeNewContext,
			}},
			"context_new_empty.lto_priv.0": {{
				Required: false,
				End:      p.bpfObjects.ObiUprobeNewContext,
			}},
			"context_run": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeContextRun,
				End:      p.bpfObjects.ObiUretprobeContextRun,
			}},
			"context_run.lto_priv.0": {{ // In Python 3.14, context_run has different symbols due to Link Time Optimization
				Required: false,
				Start:    p.bpfObjects.ObiUprobeContextRun,
				End:      p.bpfObjects.ObiUretprobeContextRun,
			}},
			"PyContext_CopyCurrent": {{
				Required: false,
				End:      p.bpfObjects.ObiUprobeCopyContext,
			}},
			"context_tp_dealloc": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeContextDealloc,
			}},
			"context_tp_dealloc.lto_priv.0": {{ // LTO builds (e.g. Python 3.14) rename the symbol
				Required: false,
				Start:    p.bpfObjects.ObiUprobeContextDealloc,
			}},
			"context_new_from_vars": {{ // In Docker, PyContext_CopyCurrent has Tail Recursion Optimization, so we need this function instead
				Required: false,
				End:      p.bpfObjects.ObiUprobeCopyContext,
			}},
		},
		"_asyncio": {
			"_asyncio_Task___init__": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeTaskInit,
				End:      p.bpfObjects.ObiUprobeTaskInitRet,
			}},
		},
		"_asyncio[< 3.12]": {
			"task_step": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeTaskStepLegacy,
				End:      p.bpfObjects.ObiUprobeTaskStepRet,
			}},
		},
		"_asyncio[>= 3.12]": {
			"task_step": {{
				Required: false,
				Start:    p.bpfObjects.ObiUprobeTaskStep,
				End:      p.bpfObjects.ObiUprobeTaskStepRet,
			}},
		},
	}
	return m
}

func (p *Tracer) USDTProbes() map[string][]*ebpfcommon.USDTProbeDesc {
	if !p.cfg.AppRuntimeMetricsEnabled() {
		return nil
	}
	hotspotFallback := p.hotspotMemoryPoolFallback()
	return map[string][]*ebpfcommon.USDTProbeDesc{
		"libjvm.so": {
			{
				Provider:    "hotspot",
				Name:        "mem__pool__gc__begin",
				Program:     p.bpfObjects.ObiUsdtHotspotMemPoolGcBegin,
				SpecsMap:    p.bpfObjects.ObiUsdtSpecs,
				IPMap:       p.bpfObjects.ObiUsdtIpToSpecId,
				SpecManager: &p.jvmUSDTManager,
				Fallback:    hotspotFallback,
			},
			{
				Provider:    "hotspot",
				Name:        "mem__pool__gc__end",
				Program:     p.bpfObjects.ObiUsdtHotspotMemPoolGcEnd,
				SpecsMap:    p.bpfObjects.ObiUsdtSpecs,
				IPMap:       p.bpfObjects.ObiUsdtIpToSpecId,
				SpecManager: &p.jvmUSDTManager,
				Fallback:    hotspotFallback,
			},
		},
	}
}

// hotspotMemoryPoolFallback reports what the HotSpot memory pool USDT probes
// would, for JVM builds shipped without them.
func (p *Tracer) hotspotMemoryPoolFallback() *ebpfcommon.USDTFallback {
	return &ebpfcommon.USDTFallback{
		Probes: []ebpfcommon.USDTFallbackProbe{
			{
				// Mangled <Name>Pool::get_memory_usage(). HotSpot names every MemoryPool
				// type <Name>Pool, so the pool types a JDK release adds match too.
				SymbolSuffix: "Pool16get_memory_usageEv",
				Start:        p.bpfObjects.ObiUprobeHotspotMemoryPoolUsage,
				Return:       p.bpfObjects.ObiUretprobeHotspotMemoryPoolUsage,
			},
			{
				SymbolPrefix: "_ZN15GCMemoryManager8gc_beginE",
				Start:        p.bpfObjects.ObiUprobeHotspotGcBegin,
				Return:       p.bpfObjects.ObiUretprobeHotspotGcBegin,
			},
			{
				SymbolPrefix: "_ZN15GCMemoryManager6gc_endE",
				Start:        p.bpfObjects.ObiUprobeHotspotGcEnd,
				Return:       p.bpfObjects.ObiUretprobeHotspotGcEnd,
			},
		},
	}
}

func (p *Tracer) SocketFilters() []*ebpf.Program {
	return []*ebpf.Program{p.bpfObjects.ObiSocketHttpFilter}
}

func (p *Tracer) SockMsgs() []ebpfcommon.SockMsg { return nil }

func (p *Tracer) SockOps() []ebpfcommon.SockOps { return nil }

func (p *Tracer) Iters() []*ebpfcommon.Iter {
	if len(p.iters) == 0 {
		p.iters = []*ebpfcommon.Iter{
			{
				Program: p.bpfObjects.ObiIterTcp,
			},
		}
	}

	return p.iters
}

func (p *Tracer) runItersForPids() {
	for _, pids := range p.pidsFilter.CurrentPIDs(ebpfcommon.PIDTypeKProbes) {
		for pid := range pids {
			p.runItersForPID(pid)
		}
	}
}

func (p *Tracer) runItersForPID(pid app.PID) {
	if len(p.iters) == 0 {
		return
	}

	info, err := os.Stat(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		p.log.Debug("netns stat failed", "pid", pid, "error", err)
		return
	}

	inode := info.Sys().(*syscall.Stat_t).Ino

	p.iterMu.Lock()
	defer p.iterMu.Unlock()

	if p.seenNetns == nil {
		p.seenNetns = expirable.NewLRU[uint64, struct{}](seenNetnsCacheLen, nil, seenNetnsTTL)
	}
	if p.seenNetns.Contains(inode) {
		return
	}

	for _, it := range p.iters {
		if err := netns.WithNetNS(int(pid), func() error {
			return it.Run(p.log)
		}); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				p.log.Debug("process gone before iterating its netns", "pid", pid)
				return
			}
			p.log.Error("error running iterator in netns", "pid", pid, "error", err)
			return
		}
	}

	p.seenNetns.Add(inode, struct{}{})
}

func (p *Tracer) Tracing() []*ebpfcommon.Tracing { return nil }

func (p *Tracer) RecordInstrumentedLib(id uint64, closers []io.Closer) {
	p.libsMux.Lock()
	defer p.libsMux.Unlock()

	module := p.instrumentedLibs.AddRef(id)

	if len(closers) > 0 {
		module.Closers = append(module.Closers, closers...)
	}

	p.log.Debug("Recorded instrumented Lib", "ino", id, "module", module)
}

func (p *Tracer) AddInstrumentedLibRef(id uint64) {
	p.RecordInstrumentedLib(id, nil)
}

func (p *Tracer) UnlinkInstrumentedLib(id uint64) {
	p.libsMux.Lock()
	module, released, err := p.instrumentedLibs.RemoveRef(id)
	p.log.Debug("Unlinking instrumented lib - before state", "ino", id, "module", module)
	p.libsMux.Unlock()

	if err != nil {
		p.log.Debug("Error unlinking instrumented lib", "ino", id, "error", err)
		return
	}

	// unlocked: every probe waits for kernel grace periods, other libraries must not queue behind it
	if released {
		if err := ebpfcommon.CloseResources(module.Closers...); err != nil {
			p.log.Debug("failed to close instrumented lib", "ino", id, "error", err)
		}
	}
}

func (p *Tracer) AlreadyInstrumentedLib(id uint64) bool {
	p.libsMux.Lock()
	defer p.libsMux.Unlock()

	module := p.instrumentedLibs.Find(id)

	p.log.Debug("checking already instrumented Lib", "ino", id, "module", module)
	return module != nil
}

func (p *Tracer) Run(
	ctx context.Context,
	ebpfEventContext *ebpfcommon.EBPFEventContext,
	eventsChan *msg.Queue[[]request.Span],
) {
	p.eventCtx = ebpfEventContext
	if p.pythonRuntime != nil {
		defer p.pythonRuntime.close()
	}
	defer p.pythonExceptions.close()

	// At this point we now have loaded the bpf objects, which means we should insert any
	// pids that are allowed into the bpf map
	if p.bpfObjects.ValidPids != nil {
		if err := p.validateValidPidsMap(); err != nil {
			p.log.Error("BPF PID filter map sizing is invalid, discovery filtering may not be enforced", "error", err)
		}
		if err := p.rebuildValidPids(); err != nil {
			p.log.Error("setting up the BPF PID filter, discovery filtering may not be enforced", "error", err)
		}
	} else {
		p.log.Error("BPF Pids map is not created yet, this is a bug.")
	}

	if !p.traceCtxMapEnabled {
		ebpfconvenience.DrainTraceContextMap[BpfObiCtxInfoT](p.log, p.bpfObjects.TracesCtxV1)
	}

	timeoutTicker := time.NewTicker(2 * time.Second)
	parseContext := ebpfEventContext.NewParseContext(&p.cfg.EBPF, eventsChan, p.pidsFilter)
	defer parseContext.Close()

	go p.watchForMisclassifedEvents(ctx)
	go p.lookForTimeouts(ctx, parseContext, timeoutTicker, eventsChan)
	defer timeoutTicker.Stop()

	p.runItersForPids()

	p.log.Info("Launching p.Tracer")

	cfg := &p.cfg.EBPF
	if p.cfg.AppRuntimeMetricsEnabled() {
		if p.runtimeMetricsSender() == nil {
			p.log.Warn("runtime metrics enabled without runtime metrics queue")
		} else {
			p.log.Debug("reading runtime metrics from shared ring buffer")
		}
	}

	if ebpfEventContext.ExceptionInput != nil {
		go ebpfcommon.ForwardRingbufWithDrainContext(
			cfg,
			p.cfg.ShutdownTimeout,
			p.bpfObjects.ExceptionEvents,
			func(_ context.Context, record *ringbuf.Record) (exceptions.Event, bool, error) {
				return ebpfcommon.ReadExceptionRecord(record, p.pidsFilter)
			},
			nil,
			p.log.With("ringbuf", "exception_events"),
			p.metrics,
		)(ctx, ebpfEventContext.ExceptionInput)
	}

	ebpfcommon.SharedRingbufWithDrainContext(
		ebpfEventContext,
		cfg,
		p.cfg.ShutdownTimeout,
		p.bpfObjects.Events,
		func(drainCtx context.Context, record *ringbuf.Record) (request.Span, bool, error) {
			return p.processSharedRingbufRecord(drainCtx, parseContext, cfg, record)
		},
		ebpfcommon.FilterInPlace(p.pidsFilter),
		p.log,
		p.metrics,
	)(ctx, []io.Closer{p}, eventsChan)
}

func (p *Tracer) processSharedRingbufRecord(
	ctx context.Context,
	parseContext *ebpfcommon.EBPFParseContext,
	cfg *config.EBPFTracer,
	record *ringbuf.Record,
) (request.Span, bool, error) {
	if handled, err := p.eventCtx.HandleInternalEvent(record); handled {
		return request.Span{}, true, err
	}

	if handled, err := ebpfcommon.HandleRuntimeMetricsRecord(
		ctx,
		p.eventCtx,
		record,
		p.pidsFilter,
		p.log,
		p.handleJVMRuntimeMetricsRecord,
	); handled {
		return request.Span{}, true, err
	}

	s, ignore, err := ebpfcommon.ReadBPFTraceAsSpan(parseContext, cfg, record, p.pidsFilter)
	if !ignore && err == nil && !s.IsValid() {
		return s, true, nil
	}
	return s, ignore, err
}

func (p *Tracer) handleJVMRuntimeMetricsRecord(
	ctx context.Context,
	record *ringbuf.Record,
) (bool, error) {
	if record == nil || len(record.RawSample) == 0 {
		return false, nil
	}

	eventType := record.RawSample[0]
	switch eventType {
	case ebpfcommon.EventTypeJVMMemoryPoolGC:
		if p.eventCtx == nil || p.eventCtx.RuntimeMetrics == nil {
			return true, nil
		}
		events, ignore, err := p.parseJVMMemoryPoolRecord(record)
		if err != nil || ignore || len(events) == 0 {
			return true, err
		}
		p.eventCtx.RuntimeMetrics.SendJVMGCMetrics(ctx, events)
		return true, nil
	case ebpfcommon.EventTypeJVMRuntimeMetrics:
		if p.eventCtx == nil || p.eventCtx.RuntimeMetrics == nil {
			return true, nil
		}
		event, ignore, err := p.parseJVMRuntimeRecord(record)
		if err != nil || ignore {
			return true, err
		}
		p.eventCtx.RuntimeMetrics.SendJVMRuntimeMetrics(ctx, []jvmruntime.JVMRuntimeEvent{event})
		return true, nil
	case ebpfcommon.EventTypeJVMGCDuration:
		if p.eventCtx == nil || p.eventCtx.RuntimeMetrics == nil {
			return true, nil
		}
		event, ignore, err := p.parseJVMGCDurationRecord(record)
		if err != nil || ignore {
			return true, err
		}
		p.eventCtx.RuntimeMetrics.SendJVMGCMetrics(ctx, []jvmruntime.JVMGCEvent{event})
		return true, nil
	default:
		return false, nil
	}
}

func (p *Tracer) parseJVMGCDurationRecord(record *ringbuf.Record) (jvmruntime.JVMGCEvent, bool, error) {
	raw, err := ebpfcommon.ReinterpretCast[BpfJvmGcDurationEvent](record.RawSample)
	if err != nil {
		return jvmruntime.JVMGCEvent{}, false, err
	}

	event := jvmruntime.ParseJVMGCDurationEvent(
		raw.Timestamp,
		raw.NsPid,
		raw.PidNsId,
		raw.DurationNs,
		raw.CollectorName,
		raw.Action,
	)
	if !ebpfcommon.DecorateJVMGCEvent(p.pidsFilter, &event) {
		return jvmruntime.JVMGCEvent{}, true, nil
	}
	return event, false, nil
}

func (p *Tracer) parseJVMRuntimeRecord(record *ringbuf.Record) (jvmruntime.JVMRuntimeEvent, bool, error) {
	raw, err := ebpfcommon.ReinterpretCast[BpfJvmRuntimeMetricsEvent](record.RawSample)
	if err != nil {
		return jvmruntime.JVMRuntimeEvent{}, false, err
	}

	event := jvmruntime.JVMRuntimeEvent{
		PID:            app.PID(raw.NsPid),
		PIDNamespaceID: raw.PidNsId,
		Time:           timing.KernelTime(raw.Timestamp),
		Values: jvmruntime.JVMRuntimeValues{
			LoadedClassCount:        raw.LoadedClassCount,
			TotalLoadedClassCount:   raw.TotalLoadedClassCount,
			UnloadedClassCount:      raw.UnloadedClassCount,
			ThreadCount:             raw.ThreadCount,
			DaemonThreadCount:       raw.DaemonThreadCount,
			AvailableProcessorCount: raw.AvailableProcessorCount,
			ProcessCPUTimeNS:        int64(raw.ProcessCpuTimeNs),
			RecentCPUUtilization:    math.Float64frombits(raw.RecentCpuUtilizationBits),
		},
	}
	if !ebpfcommon.DecorateJVMRuntimeEvent(p.pidsFilter, &event) {
		return jvmruntime.JVMRuntimeEvent{}, true, nil
	}
	if generation, ok := p.jvmGenerations.Load(app.PID(raw.GlobalPid)); ok {
		event.Generation = generation.(uint64)
	}

	return event, false, nil
}

func (p *Tracer) runtimeMetricsSender() ebpfcommon.RuntimeMetricSender {
	if p.eventCtx == nil {
		return nil
	}
	return p.eventCtx.RuntimeMetrics
}

func (p *Tracer) parseJVMMemoryPoolRecord(record *ringbuf.Record) ([]jvmruntime.JVMGCEvent, bool, error) {
	raw, err := ebpfcommon.ReinterpretCast[BpfJvmMemPoolGcEvent](record.RawSample)
	if err != nil {
		return nil, false, err
	}

	events, err := jvmruntime.ParseJVMMemoryPoolEvent(
		raw.Timestamp,
		raw.NsPid,
		raw.PidNsId,
		jvmruntime.RawJVMGCWhenType(raw.GcWhenType),
		raw.Used,
		raw.Committed,
		raw.MaxSize,
		raw.Pool,
	)
	if err != nil {
		return nil, false, err
	}

	if len(events) == 0 {
		return nil, true, nil
	}

	// All events are fanned out from one raw sample and share PID identity.
	if !ebpfcommon.DecorateJVMGCEvent(p.pidsFilter, &events[0]) {
		return nil, true, nil
	}
	for i := 1; i < len(events); i++ {
		events[i].Service = events[0].Service
	}

	if p.log != nil {
		p.log.Debug("received JVM memory pool event",
			"pid", events[0].PID,
			"service", events[0].Service.UID.Name,
			"namespace", events[0].Service.UID.Namespace,
			"pool", events[0].PoolName,
			"phase", events[0].GCPhase,
			"events", len(events),
		)
	}
	return events, false, nil
}

//nolint:cyclop
func (p *Tracer) lookForTimeouts(ctx context.Context, parseCtx *ebpfcommon.EBPFParseContext, ticker *time.Ticker, eventsChan *msg.Queue[[]request.Span]) {
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-ticker.C:
			if p.bpfObjects.OngoingHttp != nil {
				i := p.bpfObjects.OngoingHttp.Iterate()
				var k BpfPidConnectionInfoT
				var v BpfHttpInfoT
				for i.Next(&k, &v) {
					// Check if we have a lingering request which we've completed, as in it has EndMonotimeNs
					// but it hasn't been posted yet, likely missed by the logic that looks at finishing requests
					// where we track the full response. If we haven't updated the EndMonotimeNs in more than some
					// short interval, we are likely not going to finish this request from eBPF, so let's do it here.
					if v.EndMonotimeNs != 0 && v.Submitted == 0 && t.After(timing.KernelTime(v.EndMonotimeNs).Add(10*time.Second)) {
						// Must use unsafe here, the two bpfHttpInfoTs are the same but generated from different
						// ebpf2go outputs
						s, ignore, err := ebpfcommon.HTTPInfoEventToSpan(parseCtx, (*ebpfcommon.BPFHTTPInfo)(unsafe.Pointer(&v)))
						if !ignore && err == nil {
							eventsChan.SendCtx(ctx, p.pidsFilter.Filter([]request.Span{s}))
						}
						if err := p.bpfObjects.OngoingHttp.Delete(k); err != nil {
							p.log.Debug("Error deleting ongoing request", "error", err)
						}
					} else if v.EndMonotimeNs == 0 && p.cfg.EBPF.HTTPRequestTimeout.Milliseconds() > 0 && t.After(timing.KernelTime(v.StartMonotimeNs).Add(p.cfg.EBPF.HTTPRequestTimeout)) {
						// If we don't have a request finish with endTime by the configured request timeout, terminate the
						// waiting request with a timeout 408
						s, ignore, err := ebpfcommon.HTTPInfoEventToSpan(parseCtx, (*ebpfcommon.BPFHTTPInfo)(unsafe.Pointer(&v)))

						if !ignore && err == nil {
							s.Status = 408 // timeout
							if s.RequestStart == 0 {
								s.RequestStart = s.Start
							}
							s.End = s.Start + p.cfg.EBPF.HTTPRequestTimeout.Nanoseconds()

							eventsChan.SendCtx(ctx, p.pidsFilter.Filter([]request.Span{s}))
						}
						if err := p.bpfObjects.OngoingHttp.Delete(k); err != nil {
							p.log.Debug("Error deleting ongoing request", "error", err)
						}
					}
				}
			}
		}
	}
}

func (p *Tracer) watchForMisclassifedEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-ebpfcommon.MisclassifiedEvents:
			if e.EventType == ebpfcommon.EventTypeKHTTP2 {
				if p.bpfObjects.OngoingHttp2Connections != nil {
					err := p.bpfObjects.OngoingHttp2Connections.Put(
						&BpfPidConnectionInfoT{Conn: bpfConnInfoT(e.TCPInfo.ConnInfo), Pid: e.TCPInfo.Pid.HostPid},
						BpfHttp2ConnInfoDataT{Flags: e.TCPInfo.Ssl, Id: 0}, // no new connection flag (0x3)
					)
					if err != nil {
						p.log.Debug("error writing HTTP2/gRPC connection info", "error", err)
					}
				}
			}
		}
	}
}

// Cilium 0.19.0+ is adding a new private field to all the BpfConnectionInfoT
// implementations, so we can't directly do a type cast
func bpfConnInfoT(src ebpfcommon.BpfConnectionInfoT) (dst BpfConnectionInfoT) {
	dst.D_port = src.D_port
	dst.D_addr = src.D_addr
	dst.S_addr = src.S_addr
	dst.S_port = src.S_port
	return
}

func (p *Tracer) SetEventContext(ctx *ebpfcommon.EBPFEventContext) {
	p.eventCtx = ctx
	// the Go tracer may be the one reading the shared ring buffer
	ebpfcommon.RegisterProcessEventHandlers(ctx, p.pidsFilter)
}

func (p *Tracer) Capabilities() ebpfcommon.TracerCapability { return 0 }

func (p *Tracer) Required() bool {
	return true
}
