// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/amqpparser"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kafkaparser"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/mqttparser"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

var (
	errFallback = errors.New("falling back to generic handler")
	errIgnore   = errors.New("ignoring event")
)

const (
	packetTypeRequest  = 1
	packetTypeResponse = 2

	directionRecv = 0
	directionSend = 1
)

// ReadTCPRequestIntoSpan returns a request.Span from the provided ring buffer record
func ReadTCPRequestIntoSpan(parseCtx *EBPFParseContext, cfg *config.EBPFTracer, record *ringbuf.Record, filter ServiceFilter) (request.Span, bool, error) {
	event, err := ReinterpretCast[TCPRequestInfo](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}

	if event.EventSource == GenericEventSourceTypeKProbes && !filter.ValidPID(app.PID(event.Pid.UserPid), event.Pid.Ns, PIDTypeKProbes) {
		return request.Span{}, true, nil
	}

	requestBuffer, responseBuffer, firstLarge := getBuffers(parseCtx, event)

	if cfg.ProtocolDebug {
		slog.Debug("ReadTCPRequestIntoSpan: received TCP event",
			"pid", event.Pid.UserPid,
			"ns", event.Pid.Ns,
			"protocol", event.ProtocolType,
			"reqLen", event.Len,
			"respLen", event.RespLen)
		logTCPBuffers("", requestBuffer, responseBuffer)
	}

	if span, ignore, matched, err := dispatchKernelAssignedProtocol(parseCtx, event, requestBuffer, responseBuffer); matched {
		span.ParentConditional = event.ParentStatus == parentStatusConditional
		return span, ignore, err
	}

	if span, ignore, matched, err := detectGenericProtocol(parseCtx, cfg, event, requestBuffer, responseBuffer); matched {
		span.ParentConditional = event.ParentStatus == parentStatusConditional
		return span, ignore, err
	}

	if span, ignore, matched, err := detectTCPFallback(parseCtx, cfg, event, requestBuffer, responseBuffer, firstLarge, record); matched {
		return span, ignore, err
	}

	if cfg.ProtocolDebug {
		logTCPBuffers("!", requestBuffer, responseBuffer)
	}

	return request.Span{}, true, nil // ignore if we couldn't parse it
}

func logTCPBuffers(prefix string, req, resp *largebuf.LargeBuffer) {
	fmt.Printf("%s[>] %v\n", prefix, req.UnsafeView())
	fmt.Printf("%s[<] %v\n", prefix, resp.UnsafeView())
}

func emitTCPExtraSpans(parseCtx *EBPFParseContext, event *TCPRequestInfo, spans ...request.Span) {
	parentConditional := event.ParentStatus == parentStatusConditional
	for i := range spans {
		spans[i].ParentConditional = parentConditional
	}

	parseCtx.emitExtraSpans(spans...)
}

// dispatchKernelAssignedProtocol handles events where the kernel has already classified the protocol.
// returns matched=false for ProtocolTypeUnknown or when MySQL/Postgres fall back to generic detection.
func dispatchKernelAssignedProtocol(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	switch event.ProtocolType {
	case ProtocolTypeKafka:
		return dispatchKafka(parseCtx, event, requestBuffer, responseBuffer, parseCtx.kafkaTopicUUIDToName)
	case ProtocolTypeMQTT:
		return dispatchMQTT(event, requestBuffer, responseBuffer)
	case ProtocolTypeMySQL:
		return dispatchMySQL(parseCtx, event, requestBuffer, responseBuffer)
	case ProtocolTypePostgres:
		return dispatchPostgres(parseCtx, event, requestBuffer, responseBuffer)
	case ProtocolTypeMSSQL:
		return dispatchMSSQL(parseCtx, event, requestBuffer, responseBuffer)
	case ProtocolTypeSunRPC:
		return dispatchSunRPC(event, requestBuffer, responseBuffer)
	case ProtocolTypeAerospike:
		return dispatchAerospike(event, requestBuffer, responseBuffer)
	}

	return request.Span{}, false, false, nil
}

// handleKafkaEvent runs the common Kafka parse-and-emit path shared by dispatchKafka and
// matchKafkaFallback. On a parse failure it returns the raw error; the caller decides whether
// to surface it (classified packet) or swallow it as "not Kafka" (fallback path).
func handleKafkaEvent(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer, kafkaTopicUUIDToName *simplelru.LRU[kafkaparser.UUID, string]) (request.Span, bool, bool, error) {
	infos, ignore, err := ProcessPossibleKafkaEvent(event, requestBuffer, responseBuffer, kafkaTopicUUIDToName, parseCtx.kafkaConsumerGroups)

	if ignore && err == nil {
		return request.Span{}, true, true, nil // parsed kafka event, but we don't want to create a span for it
	}

	if err == nil {
		if span, ok := kafkaSpanEmittingExtras(parseCtx, event, infos); ok {
			return span, false, true, nil
		}
		return request.Span{}, true, true, nil // no topics to report
	}

	return request.Span{}, false, false, err
}

func dispatchKafka(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer, kafkaTopicUUIDToName *simplelru.LRU[kafkaparser.UUID, string]) (request.Span, bool, bool, error) {
	span, ignore, matched, err := handleKafkaEvent(parseCtx, event, requestBuffer, responseBuffer, kafkaTopicUUIDToName)
	if err != nil {
		return request.Span{}, true, true, fmt.Errorf("failed to handle Kafka event: %w", err)
	}
	return span, ignore, matched, nil
}

// kafkaSpanEmittingExtras turns the per-topic KafkaInfos of one Produce/Fetch request into spans.
// A request can reference multiple topics; we return the span for the first topic and emit the rest
// as extra spans (each gets a fresh SpanID downstream, since they share the event's trace context).
func kafkaSpanEmittingExtras(parseCtx *EBPFParseContext, event *TCPRequestInfo, infos []*KafkaInfo) (request.Span, bool) {
	if len(infos) == 0 {
		return request.Span{}, false
	}
	primary := TCPToKafkaToSpan(event, infos[0])
	if len(infos) > 1 {
		extra := make([]request.Span, 0, len(infos)-1)
		for _, info := range infos[1:] {
			extra = append(extra, TCPToKafkaToSpan(event, info))
		}
		detachExtraSpans(extra)
		emitTCPExtraSpans(parseCtx, event, extra...)
	}
	return primary, true
}

func dispatchMQTT(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	m, ignore, err := ProcessPossibleMQTTEvent(event, requestBuffer, responseBuffer)

	if ignore && err == nil {
		return request.Span{}, true, true, nil // parsed MQTT event, but we don't want to create a span for it
	}

	if err == nil {
		return TCPToMQTTToSpan(event, m), false, true, nil
	}

	return request.Span{}, true, true, fmt.Errorf("failed to handle MQTT event: %w", err)
}

func dispatchSunRPC(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	info, ignore, err := ProcessPossibleSunRPCEvent(event, requestBuffer, responseBuffer)

	if ignore && err == nil {
		return request.Span{}, true, true, nil
	}

	if err == nil {
		return TCPToSunRPCToSpan(event, info), false, true, nil
	}

	return request.Span{}, true, true, fmt.Errorf("failed to handle SunRPC event: %w", err)
}

func handleError(span request.Span, err error, name string) (request.Span, bool, bool, error) {
	if errors.Is(err, errFallback) {
		slog.Debug("falling back to generic handler", "protocol", name)
		return request.Span{}, false, false, nil
	}

	if errors.Is(err, errIgnore) {
		return request.Span{}, true, true, nil
	}

	if err != nil {
		return request.Span{}, true, true, fmt.Errorf("failed to handle %s event: %w", name, err)
	}

	return span, false, true, nil
}

func dispatchMySQL(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	span, err := handleMySQL(parseCtx, event, requestBuffer, responseBuffer)
	return handleError(span, err, "MySQL")
}

func dispatchPostgres(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	span, err := handlePostgres(parseCtx, event, requestBuffer, responseBuffer)
	return handleError(span, err, "Postgres")
}

func dispatchMSSQL(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	span, err := handleMSSQL(parseCtx, event, requestBuffer, responseBuffer)
	return handleError(span, err, "MSSQL")
}

// detectGenericProtocol runs deterministic protocol detection for unclassified events:
// SQL, FastCGI, MongoDB, Couchbase, and Memcached noreply.
func detectGenericProtocol(parseCtx *EBPFParseContext, cfg *config.EBPFTracer, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	if span, ignore, matched, err := matchSQL(parseCtx, cfg, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchFastCGI(event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchMongo(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchCouchbase(parseCtx, cfg, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchMemcachedNoreply(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	return request.Span{}, false, false, nil
}

// caches the connection's database and schema for the SQL spans that follow
func matchPostgresStartup(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	if parseCtx.postgresNamespaces == nil {
		return request.Span{}, false, false, nil
	}

	if ns, ok := parsePostgresStartup(requestBuffer); ok {
		parseCtx.postgresNamespaces.Add(event.ConnInfo, ns)
		return request.Span{}, true, true, nil
	}

	// caught reversed in the middle of communication
	if ns, ok := parsePostgresStartup(responseBuffer); ok {
		parseCtx.postgresNamespaces.Add(reverseTCPConnInfo(event.ConnInfo), ns)
		return request.Span{}, true, true, nil
	}

	return request.Span{}, false, false, nil
}

func matchMySQLConnState(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	if parseCtx.mysqlConns == nil {
		return request.Span{}, false, false, nil
	}

	if trackMySQLConnState(parseCtx, event.ConnInfo, requestBuffer, skipMySQLNoResponseCommands(requestBuffer, nil), responseBuffer) {
		return request.Span{}, true, true, nil
	}

	if trackMySQLConnState(parseCtx, reverseTCPConnInfo(event.ConnInfo), responseBuffer, skipMySQLNoResponseCommands(responseBuffer, nil), requestBuffer) {
		return request.Span{}, true, true, nil
	}

	return request.Span{}, false, false, nil
}

func matchSQL(parseCtx *EBPFParseContext, cfg *config.EBPFTracer, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	if span, ignore, matched, err := matchPostgresStartup(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchMySQLConnState(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	op, tables, sql, kind := detectSQLPayload(cfg.HeuristicSQLDetect, requestBuffer)

	if validSQL(op, len(tables) > 0, kind) {
		span := TCPToSQLToSpan(event, op, tables, sql, kind, "", nil)
		switch kind {
		case request.DBPostgres:
			span.DBNamespace = postgresNamespaceForConn(parseCtx, event.ConnInfo)
		case request.DBMySQL:
			setMySQLConnAttributes(parseCtx, event.ConnInfo, &span)
		}
		return span, false, true, nil
	}

	op, tables, sql, kind = detectSQLPayload(cfg.HeuristicSQLDetect, responseBuffer)

	if validSQL(op, len(tables) > 0, kind) {
		reverseTCPEvent(event)
		span := TCPToSQLToSpan(event, op, tables, sql, kind, "", nil)
		switch kind {
		case request.DBPostgres:
			span.DBNamespace = postgresNamespaceForConn(parseCtx, event.ConnInfo)
		case request.DBMySQL:
			setMySQLConnAttributes(parseCtx, event.ConnInfo, &span)
		}
		return span, false, true, nil
	}

	return request.Span{}, false, false, nil
}

func matchFastCGI(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	if maybeFastCGI(requestBuffer) {
		if req, ok := detectFastCGI(requestBuffer, responseBuffer); ok {
			return TCPToFastCGIToSpan(event, req), false, true, nil
		}
	}
	return request.Span{}, false, false, nil
}

func matchMongo(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	if mongoInfo := mongoInfoFromEvent(event, requestBuffer, responseBuffer, parseCtx.mongoRequestCache); mongoInfo != nil {
		return TCPToMongoToSpan(event, mongoInfo), false, true, nil
	}
	return request.Span{}, false, false, nil
}

func matchCouchbase(parseCtx *EBPFParseContext, cfg *config.EBPFTracer, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	// Check for Couchbase memcached binary protocol
	cbInfo, ignore, err := processPossibleCouchbaseEvent(event, requestBuffer, responseBuffer, parseCtx.couchbaseBucketCache, cfg.SanitizeDBQueryText)

	if err == nil {
		if ignore {
			return request.Span{}, true, true, nil
		}

		if cbInfo != nil {
			return TCPToCouchbaseToSpan(event, cbInfo), false, true, nil
		}
	}

	return request.Span{}, false, false, nil
}

func matchMemcachedNoreply(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	// Request-only events are emitted on socket close.
	// They might contain requests like memcached with noreply that we haven't seen the response for.
	if responseBuffer.Len() == 0 {
		requestReader := requestBuffer.NewReader()
		if ops, ok := parseMemcachedExplicitNoreply(&requestReader); ok {
			emitMemcachedNoreplySpans(parseCtx, event, ops)
			return request.Span{}, true, true, nil
		}
	}
	return request.Span{}, false, false, nil
}

func detectTCPFallback(parseCtx *EBPFParseContext, cfg *config.EBPFTracer, event *TCPRequestInfo, requestBuffer, responseBuffer, firstLarge *largebuf.LargeBuffer, record *ringbuf.Record) (request.Span, bool, bool, error) {
	span, ignore, matched, err := detectHeuristicProtocol(parseCtx, event, requestBuffer, responseBuffer)
	if matched {
		span.ParentConditional = event.ParentStatus == parentStatusConditional
	} else if event.ProtocolType == ProtocolTypeUnknown && len(parseCtx.tcpMultiplex.protocols) != 0 {
		x, err := newTCPExchange(record, requestBuffer, responseBuffer, firstLarge)
		if err == nil {
			spans := parseCtx.tcpMultiplex.decode(cfg, x)
			if len(spans) != 0 {
				parseCtx.emitExtraSpans(spans[1:]...)
				return spans[0], false, true, nil
			}
		} else {
			slog.Debug("error creating tcp exchange from ebpf record", "error", err)
		}
	}
	return span, ignore, matched, err
}

// detectHeuristicProtocol runs heuristic-based protocol detection as a last resort:
// Redis, Memcached, HTTP/2, NATS, AMQP, MQTT, Kafka (for packets the kernel couldn't classify),
// and SunRPC (fallback when the kernel missed the connection start).
func detectHeuristicProtocol(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	if span, ignore, matched, err := matchRedis(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchMemcached(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	// must come before MQTT: the MQTT heuristic can match the HTTP/2 connection preface,
	// silently dropping packets that should be re-routed as HTTP/2
	// We also must check for the event source here, since now generic TCP events can come from
	// the Go tracer. The backup path for HTTP2 should only run for generic kprobe events.
	if event.EventSource == GenericEventSourceTypeKProbes {
		if span, ignore, matched, err := matchHTTP2(event, requestBuffer, responseBuffer); matched {
			return span, ignore, matched, err
		}
	}
	if span, ignore, matched, err := matchNATS(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}
	if span, ignore, matched, err := matchAMQP(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}
	if span, ignore, matched, err := matchMQTT(event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	// Kafka can arrive here for packets the kernel couldn't classify (e.g. OBI attached mid-connection).
	if span, ignore, matched, err := matchKafkaFallback(parseCtx, event, requestBuffer, responseBuffer, parseCtx.kafkaTopicUUIDToName); matched {
		return span, ignore, matched, err
	}

	// SunRPC can arrive here when the kernel missed the connection start (e.g. OBI attached mid-connection).
	if span, ignore, matched, err := matchSunRPC(parseCtx, event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	if span, ignore, matched, err := matchAerospike(event, requestBuffer, responseBuffer); matched {
		return span, ignore, matched, err
	}

	return request.Span{}, false, false, nil
}

func dispatchAerospike(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	span, ignore, matched, err := matchAerospike(event, requestBuffer, responseBuffer)
	if !matched {
		return request.Span{}, true, true, nil
	}
	return span, ignore, matched, err
}

// matchAerospike detects the Aerospike native protocol (proto v2) from the
// captured request/response buffers and builds a span typed by the observed
// role: client on the application side, server on the aerospike server (asd)
// side. Only type-3 AS_MSG data requests produce a span; info/auth/compressed
// frames are left for the generic ignore path. Correlation is the generic
// per-connection direction flip.
func matchAerospike(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam

	// parseAerospikeRequest validates the proto/as_msg header itself and returns
	// nil for non-Aerospike or response frames, so it doubles as the detector.
	if info := parseAerospikeRequest(requestBuffer); info != nil {
		status, dbError := aerospikeStatus(responseBuffer)
		return TCPToAerospikeToSpan(event, info, status, dbError), false, true, nil
	}

	// We may have caught the connection mid-flight with the buffers reversed.
	if info := parseAerospikeRequest(responseBuffer); info != nil {
		reverseTCPEvent(event)
		status, dbError := aerospikeStatus(requestBuffer)
		return TCPToAerospikeToSpan(event, info, status, dbError), false, true, nil
	}

	return request.Span{}, false, false, nil
}

func matchRedis(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	if !isRedis(requestBuffer) || !isRedis(responseBuffer) {
		return request.Span{}, false, false, nil
	}

	cmds := parseRedisCommands(requestBuffer.UnsafeView())
	reversed := false

	// mid-flight attach can swap buffer roles (blocking-command replies arrive
	// receive-first); the side holding a known command word wins
	if len(cmds) == 0 || !isKnownRedisOp(cmds[0].op) {
		if respCmds := parseRedisCommands(responseBuffer.UnsafeView()); len(respCmds) > 0 &&
			(len(cmds) == 0 || isKnownRedisOp(respCmds[0].op)) {
			cmds = respCmds
			reversed = true
			reverseTCPEvent(event)
		}
	}

	if len(cmds) == 0 {
		return request.Span{}, true, true, nil // redis reply traffic with no command to attribute
	}

	// reversed events pair the commands with a stale reply, so statuses are unknowable
	var replies []redisReply
	if !reversed {
		replies = parseRedisReplies(responseBuffer.UnsafeView(), len(cmds))
	}

	spans := make([]request.Span, 0, len(cmds))
	for i := range cmds {
		cmd := &cmds[i]

		status := 0
		var redisErr request.DBError
		if i < len(replies) {
			status, redisErr = replies[i].status, replies[i].dbError
		}

		db, found := getRedisDB(event.ConnInfo, cmd.op, cmd.text, parseCtx.redisDBCache)
		if !found {
			db = -1 // if we don't have the db in cache, we assume it's not set
		}

		span := TCPToRedisToSpan(event, cmd.op, cmd.text, status, db, redisErr)
		span.DBQueryTextSanitized = cmd.sanitizedText
		spans = append(spans, span)
	}

	if len(spans) > 1 {
		detachExtraSpans(spans[1:])
		emitTCPExtraSpans(parseCtx, event, spans[1:]...)
	}

	return spans[0], false, true, nil
}

func matchMemcached(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) {
	if !isMemcached(requestBuffer, responseBuffer) {
		return request.Span{}, false, false, nil
	}

	span, err := ProcessPossibleMemcachedEvent(parseCtx, event, requestBuffer, responseBuffer)

	if errors.Is(err, errIgnore) {
		return request.Span{}, true, true, nil
	}

	if err != nil {
		return request.Span{}, true, true, fmt.Errorf("failed to handle Memcached event: %w", err)
	}

	return span, false, true, nil
}

func matchHTTP2(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	if !isHTTP2(requestBuffer, int(event.Len)) && !isHTTP2(responseBuffer, int(event.RespLen)) {
		return request.Span{}, false, false, nil
	}

	evCopy := *event
	MisclassifiedEvents <- MisclassifiedEvent{EventType: EventTypeKHTTP2, TCPInfo: &evCopy}

	return request.Span{}, true, true, nil // ignore for now, next event will be parsed
}

func matchNATS(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	info, extraInfo, ignore, err := ProcessPossibleNATSEvent(event, requestBuffer, responseBuffer)

	if ignore && err == nil {
		return request.Span{}, true, true, nil
	}

	if err != nil {
		return request.Span{}, false, false, nil
	}

	if extraInfo != nil {
		extraSpan := TCPToNATSToSpan(event, extraInfo)
		extraSpan.Type = request.EventTypeNATSServer
		extraSpan.SpanID = trace.SpanID{}

		emitTCPExtraSpans(parseCtx, event, extraSpan)
	}
	return TCPToNATSToSpan(event, info), false, true, nil
}

func matchAMQP(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	infos, ignore, err := ProcessPossibleAMQPEvent(event, requestBuffer, responseBuffer)
	if ignore && err == nil {
		return request.Span{}, true, true, nil
	}

	if err == nil {
		spans := make([]request.Span, 0, len(infos))
		for _, info := range infos {
			spans = append(spans, TCPToAMQPToSpan(event, info))
		}
		if len(spans) == 0 {
			return request.Span{}, true, true, nil
		}
		if len(spans) > 1 {
			detachExtraSpans(spans[1:])
			emitTCPExtraSpans(parseCtx, event, spans[1:]...)
		}
		return spans[0], false, true, nil
	}

	if errors.Is(err, amqpparser.ErrNotAMQP) {
		return request.Span{}, false, false, nil
	}

	slog.Debug("AMQP parsing failed after heuristic match, dropping event", "error", err)
	return request.Span{}, true, true, nil
}

func matchMQTT(event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer) (request.Span, bool, bool, error) { //nolint:unparam
	isLikelyMQTT := func(pkt *largebuf.LargeBuffer) bool {
		first, err := pkt.U8At(0)

		return err == nil && mqttparser.IsLikelyMQTT(first, pkt.Len())
	}
	// Cheap prefilter: if neither buffer has a plausible MQTT fixed-header
	// byte 0, skip the variable-length parsing entirely.
	if !isLikelyMQTT(requestBuffer) && !isLikelyMQTT(responseBuffer) {
		return request.Span{}, false, false, nil
	}

	if !isMQTT(requestBuffer) && !isMQTT(responseBuffer) {
		return request.Span{}, false, false, nil
	}

	m, ignore, err := ProcessPossibleMQTTEvent(event, requestBuffer, responseBuffer)

	if ignore && err == nil {
		return request.Span{}, true, true, nil // parsed MQTT event, but we don't want to create a span for it
	}

	if err == nil {
		return TCPToMQTTToSpan(event, m), false, true, nil
	}

	// MQTT heuristic matched but full parsing failed - ignore the packet
	slog.Debug("MQTT heuristic detection failed, ignoring", "error", err)

	return request.Span{}, false, false, nil
}

// matchKafkaFallback handles Kafka for unclassified packets (e.g. when the kernel missed the
// connection start). Unlike dispatchKafka, errors here mean "not Kafka" — no error is surfaced.
func matchKafkaFallback(parseCtx *EBPFParseContext, event *TCPRequestInfo, requestBuffer, responseBuffer *largebuf.LargeBuffer, kafkaTopicUUIDToName *simplelru.LRU[kafkaparser.UUID, string]) (request.Span, bool, bool, error) { //nolint:unparam
	span, ignore, matched, err := handleKafkaEvent(parseCtx, event, requestBuffer, responseBuffer, kafkaTopicUUIDToName)
	if err != nil {
		return request.Span{}, false, false, nil // parse failed on an unclassified packet — treat as "not Kafka"
	}
	return span, ignore, matched, nil
}

func getBuffers(parseCtx *EBPFParseContext, event *TCPRequestInfo) (req, resp, firstLarge *largebuf.LargeBuffer) {
	l := int(event.Len)
	if l < 0 || len(event.Buf) < l {
		l = len(event.Buf)
	}
	req = largebuf.NewLargeBufferFrom(event.Buf[:l])

	l = int(event.RespLen)
	if l < 0 || len(event.Rbuf) < l {
		l = len(event.Rbuf)
	}
	resp = largebuf.NewLargeBufferFrom(event.Rbuf[:l])

	if event.HasLargeBuffers == 1 {
		conn := event.ConnInfo
		first, second := uint8(packetTypeRequest), uint8(packetTypeResponse)
		if event.ProtocolType == ProtocolTypeUnknown {
			// The generic wire buffers use the sorted tuple and physical packet direction.
			sortConnectionInfo(&conn)
			if event.Direction != directionByPacketType(first, !event.IsServer) {
				first, second = second, first
			}
		}

		if b, ok := extractTCPLargeBuffer(parseCtx, event.Tp.TraceId, event.Tp.SpanId, first, directionByPacketType(first, !event.IsServer), conn, event.ProtocolType); ok {
			req, firstLarge = b, b
		}

		if b, ok := extractTCPLargeBuffer(parseCtx, event.Tp.TraceId, event.Tp.SpanId, second, directionByPacketType(second, !event.IsServer), conn, event.ProtocolType); ok {
			resp = b
		}
	}

	return req, resp, firstLarge
}

func reverseTCPEvent(trace *TCPRequestInfo) {
	trace.Direction = reverseDirection(trace.Direction)
	trace.ConnInfo = reverseTCPConnInfo(trace.ConnInfo)
}

func reverseDirection(direction uint8) uint8 {
	if direction == directionSend {
		return directionRecv
	}
	return directionSend
}

func reverseTCPConnInfo(conn BpfConnectionInfoT) BpfConnectionInfoT {
	conn.S_addr, conn.D_addr = conn.D_addr, conn.S_addr
	conn.S_port, conn.D_port = conn.D_port, conn.S_port
	return conn
}
