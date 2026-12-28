// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"fmt"
	"unsafe"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

type largeBufferKind uint8

// must match the table large_buf_kind in common.h
const (
	KindLayerWire largeBufferKind = 0
	KindLayerApp  largeBufferKind = 1
)

type largeBufferKey struct {
	traceID               [16]uint8
	spanID                [8]uint8
	packetType, direction uint8
	connInfo              BpfConnectionInfoT
	kind                  largeBufferKind
}

// must match the table large_buf_action in common.h
const (
	largeBufferActionInit = iota
	largeBufferActionAppend
	// The payload is the trace ID and span ID the buffer was sent with until
	// the request adopted another traceparent.
	largeBufferActionRekey
)

const (
	largeBufferSourceKProbes = iota
	largeBufferSourceGo
)

func appendTCPLargeBuffer(parseCtx *EBPFParseContext, record *ringbuf.Record) (request.Span, bool, error) {
	hdrSize := uint32(unsafe.Sizeof(TCPLargeBufferHeader{})) - uint32(unsafe.Sizeof(uintptr(0))) // Remove `buf` placeholder

	event, err := ReinterpretCast[TCPLargeBufferHeader](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}
	if uint64(hdrSize)+uint64(event.Len) > uint64(len(record.RawSample)) {
		return request.Span{}, true, fmt.Errorf("invalid large buffer record size: %d-byte payload exceeds %d-byte record", event.Len, len(record.RawSample))
	}

	key := largeBufferKey{
		traceID:    event.Tp.TraceId,
		spanID:     event.Tp.SpanId,
		packetType: event.PacketType,
		direction:  event.Direction,
		connInfo:   event.ConnInfo,
		kind:       largeBufferKind(event.Kind),
	}

	if parseCtx.protocolDebug {
		fmt.Printf(">>> LargeBufferAppend: (packet=%d direction=%d action=%d size=%d kind=%d traceId=%v spanId=%v)\nconnection info %v\n%s\n",
			event.PacketType, event.Direction, event.Action, event.Len, event.Kind, key.traceID, key.spanID, key.connInfo,
			string(record.RawSample[hdrSize:hdrSize+event.Len]))
	}

	chunk := record.RawSample[hdrSize : hdrSize+event.Len]
	maxBytes := parseCtx.largeBufferMaxBytes(event.Source)

	initFunc := func(b []byte) {
		lb := largebuf.NewLargeBuffer()
		appendLargeBufferChunk(lb, b, maxBytes)
		parseCtx.largeBuffers.Add(key, lb)
	}

	switch event.Action {
	case largeBufferActionInit:
		initFunc(chunk)
	case largeBufferActionAppend:
		lb, ok := parseCtx.largeBuffers.Get(key)
		if !ok {
			initFunc(chunk)
		} else {
			appendLargeBufferChunk(lb, chunk, maxBytes)
		}
	case largeBufferActionRekey:
		return request.Span{}, true, rekeyLargeBuffer(parseCtx, key, chunk)
	default:
		return request.Span{}, true, fmt.Errorf("invalid large buffer action: %d", event.Action)
	}

	// Go HTTP responses are the only ones we cannot catch without making the Go uprobe code
	// a lot more complex. The main issue is that in Go you can finish the request and never care
	// about the response, which makes it very hard to reliably complete the Go client http request.
	// This achieves the same thing as the delayed HTTP requests in kprobes, except it's done in
	// userspace.
	if event.Source == largeBufferSourceGo && event.PacketType == packetTypeResponse {
		parseCtx.refreshPendingGoHTTPClientRequest(event.ConnInfo, event.Tp.TraceId, event.Tp.SpanId)
	}

	return request.Span{}, true, nil
}

// The producers stop each message in BPF, at their protocol's size. The Go uprobes ship only HTTP and can
// miss where a message starts, which extends the previous buffer, so their buffers are also capped here.
func (ctx *EBPFParseContext) largeBufferMaxBytes(source uint8) int {
	switch source {
	case largeBufferSourceGo:
		return ctx.goHTTPMaxCapturedBytes
	default:
		return 0
	}
}

func appendLargeBufferChunk(lb *largebuf.LargeBuffer, chunk []byte, maxBytes int) {
	if maxBytes > 0 {
		chunk = chunk[:min(len(chunk), max(maxBytes-lb.Len(), 0))]
	}
	if len(chunk) > 0 {
		lb.AppendChunk(chunk)
	}
}

func rekeyLargeBuffer(parseCtx *EBPFParseContext, key largeBufferKey, previousIDs []byte) error {
	previous := key
	if len(previousIDs) != len(previous.traceID)+len(previous.spanID) {
		return fmt.Errorf("invalid large buffer rekey payload: %d bytes", len(previousIDs))
	}
	copy(previous.traceID[:], previousIDs)
	copy(previous.spanID[:], previousIDs[len(previous.traceID):])

	lb, ok := parseCtx.largeBuffers.Get(previous)
	if !ok {
		return nil
	}
	parseCtx.largeBuffers.Remove(previous)
	parseCtx.largeBuffers.Add(key, lb)
	return nil
}

func extractLargeBuffer(
	parseCtx *EBPFParseContext,
	traceID [16]uint8,
	spanID [8]uint8,
	packetType, direction uint8,
	connInfo BpfConnectionInfoT,
	kind largeBufferKind,
) (*largebuf.LargeBuffer, bool) {
	// The kind field tells us if we want to extract HTTP or TCP buffers. In normal circumstances
	// there never would be any mixup, it's either TCP or HTTP. However, when decrypt SSL we could
	// see SSL packets on the same connection before we decrypt the first SSL packet. In that instance
	// we may get TCP (SSL junk) and HTTP large buffers on the same connection and we need to
	// be able to tell them apart. For the same reason, we tell apart the special TCP protocols from
	// the generic TCP protocol
	key := largeBufferKey{
		traceID:    traceID,
		spanID:     spanID,
		packetType: packetType,
		direction:  direction,
		connInfo:   connInfo,
		kind:       kind,
	}

	lb, ok := parseCtx.largeBuffers.Get(key)
	if !ok {
		if parseCtx.protocolDebug {
			fmt.Printf("<<< LargeBufferExtract: not found! (packet=%d direction=%d kind=%d traceId=%v spanId=%v)\nconnection info %v\n", key.packetType, key.direction, int(key.kind), key.traceID, key.spanID, key.connInfo)
		}
		return nil, false
	}

	if parseCtx.protocolDebug {
		fmt.Printf("<<< LargeBufferExtract: (packet=%d direction=%d kind=%d traceId=%v spanId=%v len=%d)\nconnection info %v\n%s\n",
			key.packetType, key.direction, int(key.kind), key.traceID, key.spanID, lb.Len(), key.connInfo, lb.UnsafeView())
	}

	parseCtx.largeBuffers.Remove(key)

	return lb, true
}

// containsTCPLargeBuffer reports whether a large buffer is currently stored for
// the given key, without consuming it (unlike extractTCPLargeBuffer).
func containsTCPLargeBuffer(
	parseCtx *EBPFParseContext,
	traceID [16]uint8,
	spanID [8]uint8,
	packetType, direction uint8,
	connInfo BpfConnectionInfoT,
	protocolType BpfProtocolType,
) bool {
	key := largeBufferKey{
		traceID:    traceID,
		spanID:     spanID,
		packetType: packetType,
		direction:  direction,
		connInfo:   connInfo,
		kind:       protocolToLargeBufferKind(protocolType),
	}
	return parseCtx.largeBuffers.Contains(key)
}

func protocolToLargeBufferKind(protocolType BpfProtocolType) largeBufferKind {
	switch protocolType {
	case ProtocolTypeKafka, ProtocolTypeMySQL, ProtocolTypePostgres, ProtocolTypeMSSQL, ProtocolTypeHTTP, ProtocolTypeAerospike:
		return KindLayerApp
	}
	// No large buffers for MQTT the rest are generic TCP buffers
	return KindLayerWire
}

func extractTCPLargeBuffer(
	parseCtx *EBPFParseContext,
	traceID [16]uint8,
	spanID [8]uint8,
	packetType, direction uint8,
	connInfo BpfConnectionInfoT,
	protocolType BpfProtocolType,
) (*largebuf.LargeBuffer, bool) {
	return extractLargeBuffer(parseCtx, traceID, spanID, packetType, direction, connInfo, protocolToLargeBufferKind(protocolType))
}
