// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
)

type probe struct {
	name    string
	program *ebpf.Program
	enabled bool
}

// Program names
const (
	progObiStatsKprobeTCPCloseSrtt                        = "obi_stats_kprobe_tcp_close_srtt"
	progObiStatsTpTCPDestroySock                          = "obi_stats_tp_tcp_destroy_sock"
	progObiStatsTpInetSockSetStateConnRole                = "obi_stats_tp_inet_sock_set_state_conn_role"
	progObiStatsTpInetSockSetStateTCPFailedConnection     = "obi_stats_tp_inet_sock_set_state_tcp_failed_connection"
	progObiStatsTpInetSockSetStateTCPSuccessfulConnection = "obi_stats_tp_inet_sock_set_state_tcp_successful_connection"
	progObiStatsRawTpTCPRetransmitSkb                     = "obi_stats_raw_tp_tcp_retransmit_skb"
	progObiStatsRawTpTCPSendReset                         = "obi_stats_raw_tp_tcp_send_reset"
	progObiStatsRawTpTCPReceiveReset                      = "obi_stats_raw_tp_tcp_receive_reset"
	progObiStatsRawTpTCPDestroySockSegRst                 = "obi_stats_raw_tp_tcp_destroy_sock_seg_rst"
	progObiStatsRawTpTCPDestroySockIoFlush                = "obi_stats_raw_tp_tcp_destroy_sock_io_flush"
	progObiStatsKprobeTCPDisconnect                       = "obi_stats_kprobe_tcp_disconnect"
	progObiStatsKprobeTCPSend                             = "obi_stats_kprobe_tcp_send"
	progObiStatsKretprobeTCPSendmsgLocked                 = "obi_stats_kretprobe_tcp_sendmsg_locked"
	progObiStatsKretprobeDoTCPSendpages                   = "obi_stats_kretprobe_do_tcp_sendpages"
	progObiStatsKprobeTCPCleanupRbuf                      = "obi_stats_kprobe_tcp_cleanup_rbuf"
	progObiStatsKprobeTCPRcvStateProcess                  = "obi_stats_kprobe_tcp_rcv_state_process"
)

// Hook point names, grouped by attach type.
const (
	// Kprobes: kernel function names.
	KprobeTCPClose           = "tcp_close"
	KprobeTCPDisconnect      = "tcp_disconnect"
	KprobeTCPSendMsgLocked   = "tcp_sendmsg_locked"
	KprobeDoTCPSendPages     = "do_tcp_sendpages"
	KprobeTCPCleanupRbuf     = "tcp_cleanup_rbuf"
	KprobeTCPRcvStateProcess = "tcp_rcv_state_process"

	// Tracepoints: group/name, are validated by TestTracepointConstantFormat
	TracepointInetSockSetState = "sock/inet_sock_set_state"
	TracepointTCPDestroySock   = "tcp/tcp_destroy_sock"

	// Raw tracepoints: name only (no group prefix).
	RawTracepointTCPRetransmitSkb = "tcp_retransmit_skb"
	RawTracepointTCPSendReset     = "tcp_send_reset"
	RawTracepointTCPReceiveReset  = "tcp_receive_reset"
	RawTracepointTCPDestroySock   = "tcp_destroy_sock"
)

// $BPF_CLANG and $BPF_CFLAGS are set by the Makefile.
//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -type stat_type -type tcp_fail_reason -type tcp_handshake_role -type network_io_direction -type tcp_reset_cause -type tcp_io_t -type tcp_rtt_t -type tcp_failed_connection_t -type tcp_retransmit_t -type tcp_successful_connection_t -type tcp_reset_t -target $BPF_TARGETS Stats ../../../../bpf/statsolly/stats.c -- -I../../../../bpf

type StatsFetcher struct {
	log       *slog.Logger
	objects   *StatsObjects
	closables []io.Closer
}

func tlog() *slog.Logger {
	return slog.With("component", "ebpf.StatFetcher")
}

// connRoleUsed reports whether sock_role must be filled. A single shared probe writes it for
// every consumer, so it is needed if any enabled metric that reads it selects the attribute.
// The tcp successful connection probe derives the role from oldstate and never reads sock_role.
func connRoleUsed(features *export.Features, attrSel *attributes.AttrSelector) bool {
	return (features.StatsTCPRtt() && roleSelected(attrSel, attributes.StatTCPRtt)) ||
		(features.StatsTCPFailedConnections() && roleSelected(attrSel, attributes.StatTCPFailedConnections)) ||
		(features.StatsTCPIo() && roleSelected(attrSel, attributes.StatTCPIo)) ||
		tcpRetransmitRoleUsed(features, attrSel)
}

// tcpRetransmitRoleUsed must match the export side: when false, the retransmit probe skips
// the role lookup and no exporter reads the role.
func tcpRetransmitRoleUsed(features *export.Features, attrSel *attributes.AttrSelector) bool {
	return features.StatsTCPRetransmits() && roleSelected(attrSel, attributes.StatTCPRetransmits)
}

func roleSelected(attrSel *attributes.AttrSelector, metric attributes.Name) bool {
	return slices.Contains(attrSel.For(metric), attr.NetworkTCPHandshakeRole)
}

func NewStatsFetcher(cfg *config.EBPFTracer, features *export.Features, selectorCfg *attributes.SelectorConfig) (*StatsFetcher, error) {
	tlog := tlog()
	if err := rlimit.RemoveMemlock(); err != nil {
		tlog.Warn("can't remove mem lock. The agent could not be able to start eBPF programs",
			"error", err)
	}

	objects := StatsObjects{}
	spec, err := LoadStats()
	if err != nil {
		return nil, fmt.Errorf("loading BPF data: %w", err)
	}

	// UndefinedGroup is intentional: we only need to check NetworkTCPHandshakeRole,
	// which is a direct metric attribute.
	attrSel, err := attributes.NewAttrSelector(attributes.UndefinedGroup, selectorCfg)
	if err != nil {
		return nil, fmt.Errorf("creating attr selector: %w", err)
	}
	roleUsed := connRoleUsed(features, attrSel)

	var toDisable []string
	if !features.StatsTCPFailedConnections() {
		toDisable = append(toDisable, progObiStatsTpInetSockSetStateTCPFailedConnection)
	}
	if !features.StatsTCPSuccessfulConnections() {
		toDisable = append(toDisable, progObiStatsTpInetSockSetStateTCPSuccessfulConnection)
	}
	if !roleUsed {
		toDisable = append(toDisable, progObiStatsTpInetSockSetStateConnRole, progObiStatsTpTCPDestroySock)
	}
	if !features.StatsTCPRtt() {
		toDisable = append(toDisable, progObiStatsKprobeTCPCloseSrtt)
	}
	if !features.StatsTCPRetransmits() {
		toDisable = append(toDisable, progObiStatsRawTpTCPRetransmitSkb)
	}
	if !features.StatsTCPResets() {
		toDisable = append(toDisable, progObiStatsRawTpTCPSendReset, progObiStatsRawTpTCPReceiveReset, progObiStatsKprobeTCPRcvStateProcess, progObiStatsRawTpTCPDestroySockSegRst)
	}
	if !features.StatsTCPIo() {
		toDisable = append(toDisable, progObiStatsKprobeTCPSend, progObiStatsKretprobeTCPSendmsgLocked, progObiStatsKretprobeDoTCPSendpages, progObiStatsKprobeTCPCleanupRbuf, progObiStatsRawTpTCPDestroySockIoFlush, progObiStatsKprobeTCPDisconnect)
	}

	if err := fixupSpec(spec, toDisable); err != nil {
		return nil, fmt.Errorf("fixing up BPF spec: %w", err)
	}

	ebpfconvenience.SetupMapSizes(spec, cfg.MapsConfig.GlobalScaleFactor)

	constants := map[string]any{
		"g_bpf_debug":                       cfg.BpfDebug,
		"stats_wakeup_data_bytes":           uint32(cfg.StatsWakeupDataBytes),
		"stats_tcp_retransmit_role_enabled": tcpRetransmitRoleUsed(features, attrSel),
	}
	// tcp_io records the socket's pid in OBI's pid namespace, which these constants describe
	maps.Copy(constants, ebpfcommon.PIDFilterConstants())

	sharedMaps := map[string]*ebpf.Map{}
	var mu sync.Mutex
	if err := ebpfconvenience.LoadSpec(spec, &objects, constants, sharedMaps, &mu, "", nil); err != nil {
		return nil, fmt.Errorf("loading stats eBPF spec: %w", err)
	}

	var closables []io.Closer

	// attached before the io probes, so every tcp_io_accum entry they write is deleted with its socket
	if features.StatsTCPIo() {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    RawTracepointTCPDestroySock,
			Program: objects.ObiStatsRawTpTcpDestroySockIoFlush,
		})
		if err != nil {
			return nil, fmt.Errorf("failed raw tracepoint attachment %s: %w", RawTracepointTCPDestroySock, err)
		}
		closables = append(closables, l)
	}

	// kprobes
	for _, k := range []probe{
		{
			name:    KprobeTCPClose,
			program: objects.ObiStatsKprobeTcpCloseSrtt,
			enabled: features.StatsTCPRtt(),
		},
		// attached before the io probes, like the tcp_destroy_sock flush
		{
			name:    KprobeTCPDisconnect,
			program: objects.ObiStatsKprobeTcpDisconnect,
			enabled: features.StatsTCPIo(),
		},
		{
			name:    KprobeTCPSendMsgLocked,
			program: objects.ObiStatsKprobeTcpSend,
			enabled: features.StatsTCPIo(),
		},
		{
			name:    KprobeTCPCleanupRbuf,
			program: objects.ObiStatsKprobeTcpCleanupRbuf,
			enabled: features.StatsTCPIo(),
		},
		{
			name:    KprobeTCPRcvStateProcess,
			program: objects.ObiStatsKprobeTcpRcvStateProcess,
			enabled: features.StatsTCPResets(),
		},
	} {
		if !k.enabled {
			continue
		}

		l, err := kprobe.Attach(k.name, k.program, false)
		if err != nil {
			closeAll(closables)
			return nil, fmt.Errorf("failed kprobe attachment %s: %w", k.name, err)
		}
		closables = append(closables, l)
	}

	// kretprobes
	for _, k := range []probe{
		{
			name:    KprobeTCPSendMsgLocked,
			program: objects.ObiStatsKretprobeTcpSendmsgLocked,
			enabled: features.StatsTCPIo(),
		},
	} {
		if !k.enabled {
			continue
		}
		l, err := kprobe.Attach(k.name, k.program, true)
		if err != nil {
			closeAll(closables)
			return nil, fmt.Errorf("failed kretprobe attachment %s: %w", k.name, err)
		}
		closables = append(closables, l)
	}

	if features.StatsTCPIo() {
		closables = append(closables, attachDoTCPSendPages(tlog, &objects)...)
	}

	// tracepoints
	for _, t := range []probe{
		{
			name:    TracepointInetSockSetState,
			program: objects.ObiStatsTpInetSockSetStateTcpSuccessfulConnection,
			enabled: features.StatsTCPSuccessfulConnections(),
		},
		{
			name:    TracepointInetSockSetState,
			program: objects.ObiStatsTpInetSockSetStateTcpFailedConnection,
			enabled: features.StatsTCPFailedConnections(),
		},
		// attached before conn_role, so no sock_role entry is written without its delete
		{
			name:    TracepointTCPDestroySock,
			program: objects.ObiStatsTpTcpDestroySock,
			enabled: roleUsed,
		},
		{
			name:    TracepointInetSockSetState,
			program: objects.ObiStatsTpInetSockSetStateConnRole,
			enabled: roleUsed,
		},
	} {
		if !t.enabled {
			continue
		}

		group, tp, _ := strings.Cut(t.name, "/")
		l, err := link.Tracepoint(group, tp, t.program, nil)
		if err != nil {
			closeAll(closables)
			return nil, fmt.Errorf("failed tracepoint attachment %s: %w", t.name, err)
		}
		closables = append(closables, l)
	}

	// raw tracepoints
	for _, t := range []probe{
		{
			name:    RawTracepointTCPRetransmitSkb,
			program: objects.ObiStatsRawTpTcpRetransmitSkb,
			enabled: features.StatsTCPRetransmits(),
		},
		{
			name:    RawTracepointTCPSendReset,
			program: objects.ObiStatsRawTpTcpSendReset,
			enabled: features.StatsTCPResets(),
		},
		{
			name:    RawTracepointTCPReceiveReset,
			program: objects.ObiStatsRawTpTcpReceiveReset,
			enabled: features.StatsTCPResets(),
		},
		{
			name:    RawTracepointTCPDestroySock,
			program: objects.ObiStatsRawTpTcpDestroySockSegRst,
			enabled: features.StatsTCPResets(),
		},
	} {
		if !t.enabled {
			continue
		}
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    t.name,
			Program: t.program,
		})
		if err != nil {
			closeAll(closables)
			return nil, fmt.Errorf("failed raw tracepoint attachment %s: %w", t.name, err)
		}
		closables = append(closables, l)
	}

	return &StatsFetcher{
		log:       tlog,
		objects:   &objects,
		closables: closables,
	}, nil
}

var (
	kernelHasSymbol = ebpfcommon.KernelHasSymbol
	attachKprobe    = kprobe.Attach
)

// sockmap sends go through do_tcp_sendpages before kernel 6.5, which removed it
func attachDoTCPSendPages(log *slog.Logger, objects *StatsObjects) []io.Closer {
	found, err := kernelHasSymbol(ebpfcommon.KSymDoTCPSendPages)
	if err != nil {
		log.Warn("kernel symbol not checked, TCP IO metrics may miss the bytes sent by sockets in a sockmap",
			"symbol", KprobeDoTCPSendPages, "error", err)
		return nil
	}
	if !found {
		return nil
	}

	var closables []io.Closer

	for _, p := range []struct {
		program *ebpf.Program
		ret     bool
	}{
		{program: objects.ObiStatsKretprobeDoTcpSendpages, ret: true},
		{program: objects.ObiStatsKprobeTcpSend},
	} {
		l, err := attachKprobe(KprobeDoTCPSendPages, p.program, p.ret)
		if err != nil {
			log.Warn("kprobe not attached, TCP IO metrics miss the bytes sent by sockets in a sockmap",
				"symbol", KprobeDoTCPSendPages, "error", err)
			// an entry probe without its return probe leaves entries nobody consumes
			closeAll(closables)
			return nil
		}
		closables = append(closables, l)
	}

	return closables
}

func closeAll(closables []io.Closer) {
	for _, c := range closables {
		if c != nil {
			c.Close()
		}
	}
}

// Close any resources that are taken
func (m *StatsFetcher) Close() error {
	m.log.Debug("unregistering eBPF objects")

	var errs []error
	for _, c := range m.closables {
		if c != nil {
			errs = append(errs, c.Close())
		}
	}
	return errors.Join(errs...)
}

// StatsEventsMap returns the ring buffer map for stats events.
// The caller (ForwardRingbuf) is responsible for creating and closing the reader.
func (m *StatsFetcher) StatsEventsMap() *ebpf.Map {
	return m.objects.StatsEvents
}

func (m *StatsFetcher) DebugEventsMap() *ebpf.Map {
	return m.objects.DebugEvents
}

func (m *StatsFetcher) TCPIoAccumMap() *ebpf.Map {
	return m.objects.TcpIoAccum
}

// fixupSpec replaces disabled programs with no-op stubs before loading,
// preventing unused eBPF code from being loaded into the kernel.
func fixupSpec(spec *ebpf.CollectionSpec, toDisable []string) error {
	for _, name := range toDisable {
		prog := spec.Programs[name]
		if prog == nil {
			return fmt.Errorf("unknown program name %s", name)
		}
		spec.Programs[name] = &ebpf.ProgramSpec{
			Name:         "stats_dummy",
			Type:         prog.Type,
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
			License:      "Dual MIT/GPL",
		}
	}
	return nil
}
