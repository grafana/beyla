// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stats // import "go.opentelemetry.io/obi/pkg/internal/statsolly/stats"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	ciliumebpf "github.com/cilium/ebpf"

	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func rtlog() *slog.Logger {
	return slog.With("component", "stat.RingBufTracer")
}

// RingBufTracer reads stat events from an eBPF ring buffer, batches them, and
// forwards batches to the pipeline using the shared ForwardRingbuf infrastructure.
type RingBufTracer struct {
	statsMap *ciliumebpf.Map
	cfg      *config.EBPFTracer
	forward  func(context.Context, *msg.Queue[[]*ebpf.Stat])
}

// NewRingBufTracer exports the tcp io close events through ioTotals, which the TCPIoSweeper
// shares, so the bytes a sweep already exported are not exported again.
func NewRingBufTracer(statsMap *ciliumebpf.Map, cfg *config.EBPFTracer, shutdownTimeout time.Duration, ioTotals *TCPIoTotals) *RingBufTracer {
	parse := func(_ context.Context, record *ringbuf.Record) (*ebpf.Stat, bool, error) {
		return parseStat(ioTotals, record)
	}
	return &RingBufTracer{
		statsMap: statsMap,
		cfg:      cfg,
		forward:  ebpfcommon.ForwardRingbufWithDrainContext(cfg, shutdownTimeout, statsMap, parse, nil, rtlog(), nil),
	}
}

func (m *RingBufTracer) TraceLoop(out *msg.Queue[[]*ebpf.Stat]) swarm.RunFunc {
	return func(ctx context.Context) {
		defer out.MarkCloseable()
		m.forward(ctx, out)
	}
}

func parseStat(ioTotals *TCPIoTotals, record *ringbuf.Record) (*ebpf.Stat, bool, error) {
	stat, err := handleStatEvent(ioTotals, record)
	if err != nil {
		return nil, false, err
	}
	// sweeps already exported every byte of this closed socket
	if stat.TCPIo != nil && stat.TCPIo.Bytes == 0 {
		return nil, true, nil
	}
	return &stat, false, nil
}

func handleStatEvent(ioTotals *TCPIoTotals, record *ringbuf.Record) (ebpf.Stat, error) {
	if record == nil || len(record.RawSample) == 0 {
		return ebpf.Stat{}, errors.New("empty stats event")
	}

	eventType := ebpf.StatType(record.RawSample[0])
	switch eventType {
	case ebpf.StatTypeTCPRtt:
		return readTCPRttIntoStat(record)
	case ebpf.StatTypeTCPFailedConnection:
		return readTCPFailedConnectionsIntoStat(record)
	case ebpf.StatTypeTCPSuccessfulConnection:
		return readTCPSuccessfulConnectionsIntoStat(record)
	case ebpf.StatTypeTCPRetransmit:
		return readTCPRetransmitIntoStat(record)
	case ebpf.StatTypeTCPIo:
		return readTCPIoIntoStat(ioTotals, record)
	case ebpf.StatTypeTCPReset:
		return readTCPResetIntoStat(record)
	default:
		return ebpf.Stat{}, fmt.Errorf("unknown stats event [type %d]", uint8(eventType))
	}
}

func connToCommonAttrs(conn ebpf.Conn) pipe.CommonAttrs {
	if conn.S_port == 0 && conn.D_port == 0 {
		return pipe.CommonAttrs{}
	}
	return pipe.CommonAttrs{
		SrcAddr: pipe.IPAddr(conn.S_addr),
		DstAddr: pipe.IPAddr(conn.D_addr),
		SrcPort: conn.S_port,
		DstPort: conn.D_port,
	}
}

func readTCPRttIntoStat(record *ringbuf.Record) (ebpf.Stat, error) {
	event, err := ebpfcommon.ReinterpretCast[ebpf.StatsTCPRtt](record.RawSample)
	if err != nil {
		return ebpf.Stat{}, err
	}
	return ebpf.Stat{
		Type: ebpf.StatTypeTCPRtt,
		TCPRtt: &ebpf.TCPRtt{
			SrttUs: event.SrttUs,
			Role:   event.Role,
		},
		CommonAttrs: connToCommonAttrs(event.Conn),
	}, nil
}

func readTCPFailedConnectionsIntoStat(record *ringbuf.Record) (ebpf.Stat, error) {
	event, err := ebpfcommon.ReinterpretCast[ebpf.StatsTCPFailedConnection](record.RawSample)
	if err != nil {
		return ebpf.Stat{}, err
	}
	return ebpf.Stat{
		Type: ebpf.StatTypeTCPFailedConnection,
		TCPFailedConnection: &ebpf.TCPFailedConnection{
			Reason: event.Reason,
			Role:   event.Role,
		},
		CommonAttrs: connToCommonAttrs(event.Conn),
	}, nil
}

func readTCPSuccessfulConnectionsIntoStat(record *ringbuf.Record) (ebpf.Stat, error) {
	event, err := ebpfcommon.ReinterpretCast[ebpf.StatsTCPSuccessfulConnection](record.RawSample)
	if err != nil {
		return ebpf.Stat{}, err
	}
	return ebpf.Stat{
		Type: ebpf.StatTypeTCPSuccessfulConnection,
		TCPSuccessfulConnection: &ebpf.TCPSuccessfulConnection{
			Role: event.Role,
		},
		CommonAttrs: connToCommonAttrs(event.Conn),
	}, nil
}

func readTCPRetransmitIntoStat(record *ringbuf.Record) (ebpf.Stat, error) {
	event, err := ebpfcommon.ReinterpretCast[ebpf.StatsTCPRetransmit](record.RawSample)
	if err != nil {
		return ebpf.Stat{}, err
	}
	return ebpf.Stat{
		Type:              ebpf.StatTypeTCPRetransmit,
		TCPRetransmit:     true,
		TCPRetransmitRole: event.Role,
		CommonAttrs:       connToCommonAttrs(event.Conn),
	}, nil
}

func readTCPIoIntoStat(ioTotals *TCPIoTotals, record *ringbuf.Record) (ebpf.Stat, error) {
	event, err := ebpfcommon.ReinterpretCast[ebpf.StatsTCPIo](record.RawSample)
	if err != nil {
		return ebpf.Stat{}, err
	}
	key := tcpIoKey{sockPtr: event.SockPtr, startNs: event.StartNs, direction: event.Direction}
	return ebpf.Stat{
		Type: ebpf.StatTypeTCPIo,
		TCPIo: &ebpf.TCPIo{
			Direction: event.Direction,
			Role:      event.Role,
			Bytes:     ioTotals.closeDelta(key, event.Bytes),
		},
		CommonAttrs: tcpIoCommonAttrs(event.Conn, event.CgroupID, event.PID, event.StartNs),
	}, nil
}

func tcpIoCommonAttrs(conn ebpf.Conn, cgroupID uint64, pid uint32, startNs uint64) pipe.CommonAttrs {
	attrs := connToCommonAttrs(conn)
	attrs.SrcCgroupID = cgroupID
	attrs.SrcPID = pid
	attrs.SrcStartNs = startNs
	return attrs
}

func readTCPResetIntoStat(record *ringbuf.Record) (ebpf.Stat, error) {
	event, err := ebpfcommon.ReinterpretCast[ebpf.StatsTCPReset](record.RawSample)
	if err != nil {
		return ebpf.Stat{}, err
	}
	return ebpf.Stat{
		Type: ebpf.StatTypeTCPReset,
		TCPReset: &ebpf.TCPReset{
			Direction: event.Direction,
			Cause:     event.Cause,
		},
		CommonAttrs: connToCommonAttrs(event.Conn),
	}, nil
}
