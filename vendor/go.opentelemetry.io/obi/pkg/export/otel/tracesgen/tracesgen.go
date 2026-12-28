// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracesgen // import "go.opentelemetry.io/obi/pkg/export/otel/tracesgen"

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	expirable2 "github.com/hashicorp/golang-lru/v2/expirable"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	trace2 "go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel/idgen"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	obiconv "go.opentelemetry.io/obi/pkg/internal/semconv"
	"go.opentelemetry.io/obi/pkg/internal/sqlprune"
	"go.opentelemetry.io/obi/pkg/metadata"
)

const userAgentHeader = "user-agent"

// userAgentAttributes reports user_agent.original, which semconv makes
// recommended on server spans and opt-in on client spans.
//
// A captured header wins, so an operator's exclude or obfuscate rule for
// User-Agent governs this attribute too. Without such a rule only server spans
// fall back to the parsed request; a client span reports it solely when the
// operator opted in by capturing the header.
func userAgentAttributes(span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if _, ok := optionalAttrs[attr.UserAgentOriginal]; !ok {
		return nil
	}

	if httpTransportScopeOf(span) != httpTransportAll {
		return nil
	}

	if ua := capturedUserAgent(span); ua != "" {
		return []attribute.KeyValue{semconv.UserAgentOriginal(ua)}
	}

	if span.Type == request.EventTypeHTTP && span.UserAgent != "" {
		return []attribute.KeyValue{semconv.UserAgentOriginal(span.UserAgent)}
	}

	return nil
}

func capturedUserAgent(span *request.Span) string {
	for name, values := range span.RequestHeaders {
		if strings.EqualFold(name, userAgentHeader) && len(values) > 0 {
			return values[0]
		}
	}

	return ""
}

// httpMethodAttributes clamps a method outside the semconv enum to _OTHER,
// keeping the wire value on http.request.method_original. A method the parser
// could not read is not known to the instrumentation, so it clamps too.
func httpMethodAttributes(method string, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if request.IsKnownHTTPMethod(method) {
		return []attribute.KeyValue{request.HTTPRequestMethod(method)}
	}

	attrs := []attribute.KeyValue{semconv.HTTPRequestMethodOther}

	// Conditionally required only when it differs from http.request.method, so a
	// wire method of literally _OTHER reports nothing extra. An unparsed method
	// has no original to report either.
	if _, ok := optionalAttrs[attr.HTTPRequestMethodOrig]; ok && method != "" && method != request.HTTPMethodOther {
		attrs = append(attrs, semconv.HTTPRequestMethodOriginal(method))
	}

	return attrs
}

// GenAI conventions are maintained separately from the core Go semconv package.
const (
	genAIOutputTypeKey                 = attribute.Key("gen_ai.output.type")
	openAIRequestServiceTierKey        = attribute.Key("openai.request.service_tier")
	openAIResponseServiceTierKey       = attribute.Key("openai.response.service_tier")
	openAIResponseSystemFingerprintKey = attribute.Key("openai.response.system_fingerprint")
	genAIRequestStreamKey              = attribute.Key("gen_ai.request.stream")
	genAIUsageCacheCreationInputTokens = attribute.Key("gen_ai.usage.cache_creation.input_tokens")
	genAIUsageCacheReadInputTokens     = attribute.Key("gen_ai.usage.cache_read.input_tokens")
	genAIUsageReasoningOutputTokens    = attribute.Key("gen_ai.usage.reasoning.output_tokens")
	openAIAPITypeKey                   = attribute.Key("openai.api.type")
	openAIRequestQuestionsKey          = attribute.Key("openai.request.questions")
	awsBedrockGuardrailIDKey           = attribute.Key("aws.bedrock.guardrail.id")
	genAIResponseErrorControlKey       = attribute.Key("obi.internal.gen_ai.response.error")
)

type TraceSpanAndAttributes struct {
	Span                     *request.Span
	Attributes               []attribute.KeyValue
	DisableRequestPhaseSpans bool
	// RecordOnly spans are exported without the sampled flag, as the sampler decided
	RecordOnly bool
}

type SpanAttr struct {
	ValLength uint16
	Vtype     uint8
	Reserved  uint8
	Key       [32]uint8
	Value     [128]uint8
}

// UserSelectedAttributes must remain public for collectors embedding OBI
func UserSelectedAttributes(selectorCfg *attributes.SelectorConfig) (map[attr.Name]struct{}, error) {
	// Get user attributes
	attribProvider, err := attributes.NewAttrSelector(attributes.GroupTraces, selectorCfg)
	if err != nil {
		return nil, err
	}
	traceAttrsArr := attribProvider.For(attributes.Traces)
	traceAttrs := make(map[attr.Name]struct{})
	for _, a := range traceAttrsArr {
		traceAttrs[a] = struct{}{}
	}

	return traceAttrs, err
}

// GroupSpans must remain public for collectors embedding OBI.
func GroupSpans(ctx context.Context, spans []request.Span, traceAttrs map[attr.Name]struct{}, sampler trace.Sampler, is instrumentations.InstrumentationSelection, redactKeys ...string) map[svc.UID][]TraceSpanAndAttributes {
	return GroupSpansWithOptions(ctx, spans, traceAttrs, sampler, is, GroupSpansOptions{RedactKeys: redactKeys})
}

type GroupSpansOptions struct {
	RedactKeys                   []string
	RedactionReplacement         *string
	SanitizeDBQueryText          bool
	DisableHTTPRequestPhaseSpans bool
}

func GroupSpansWithOptions(ctx context.Context, spans []request.Span, traceAttrs map[attr.Name]struct{}, sampler trace.Sampler, is instrumentations.InstrumentationSelection, opts GroupSpansOptions) map[svc.UID][]TraceSpanAndAttributes {
	spanGroups := map[svc.UID][]TraceSpanAndAttributes{}
	redactSet := buildRedactSet(opts.RedactKeys)
	replacement := defaultQueryParamReplacement
	if opts.RedactionReplacement != nil {
		replacement = url.QueryEscape(*opts.RedactionReplacement)
	}

	for i := range spans {
		span := &spans[i]
		if span.InternalSignal() {
			continue
		}
		if SpanDiscarded(span, is) {
			continue
		}

		selectedAttrs := traceAttributesSelectorInternal(span, traceAttrs, redactSet, opts.SanitizeDBQueryText, replacement)
		samplerAttrs, responseErrorSelected := removeGenAIResponseErrorControl(selectedAttrs)

		spanSampler := func() trace.Sampler {
			if span.Service.Sampler != nil {
				return span.Service.Sampler
			}

			return sampler
		}

		sr := spanSampler().ShouldSample(trace.SamplingParameters{
			ParentContext: samplingParentContext(ctx, span),
			Name:          span.TraceName(),
			TraceID:       span.TraceID,
			Kind:          spanKind(span),
			Attributes:    samplerAttrs,
		})

		if sr.Decision == trace.Drop {
			continue
		}

		group, ok := spanGroups[span.Service.UID]
		if !ok {
			group = []TraceSpanAndAttributes{}
		}
		exportAttrs := samplerAttrs
		if responseErrorSelected {
			exportAttrs = append(slices.Clone(samplerAttrs), genAIResponseErrorControlKey.Bool(true))
		}

		disableRequestPhaseSpans := span.Type == request.EventTypeHTTP && opts.DisableHTTPRequestPhaseSpans

		group = append(group, TraceSpanAndAttributes{
			Span:                     span,
			Attributes:               exportAttrs,
			DisableRequestPhaseSpans: disableRequestPhaseSpans,
			RecordOnly:               sr.Decision == trace.RecordOnly,
		})
		spanGroups[span.Service.UID] = group
	}

	return spanGroups
}

// samplingParentContext gives parent-based samplers the parent's decision. eBPF
// samples each span with its process's sampler, and under a parent-based one a
// span keeps its parent's flags, so the span's own flags stand for the parent's.
func samplingParentContext(ctx context.Context, span *request.Span) context.Context {
	parentSpanID := span.ParentSpanID
	if !parentSpanID.IsValid() && span.ParentConditional {
		parentSpanID = span.SpanID
	}

	if !parentSpanID.IsValid() {
		return ctx
	}

	return trace2.ContextWithSpanContext(ctx, trace2.NewSpanContext(trace2.SpanContextConfig{
		TraceID:    span.TraceID,
		SpanID:     parentSpanID,
		TraceFlags: trace2.TraceFlags(span.TraceFlags),
		Remote:     true,
	}))
}

// GenerateTracesWithAttributes must remain public for collectors embedding OBI
func GenerateTracesWithAttributes(
	cache *expirable2.LRU[svc.UID, []attribute.KeyValue],
	svc *svc.Attrs,
	envResourceAttrs []attribute.KeyValue,
	nodeMeta *metadata.NodeMeta,
	spans []TraceSpanAndAttributes,
	reporterName string,
	extraResAttrs ...attribute.KeyValue,
) ptrace.Traces {
	return generateTracesWithAttributes(cache, svc, envResourceAttrs, nodeMeta, spans, reporterName, nil, extraResAttrs...)
}

func GenerateTracesWithSelectedResourceAttributes(
	cache *expirable2.LRU[svc.UID, []attribute.KeyValue],
	svc *svc.Attrs,
	envResourceAttrs []attribute.KeyValue,
	nodeMeta *metadata.NodeMeta,
	spans []TraceSpanAndAttributes,
	reporterName string,
	attrSelector attributes.Selection,
	extraResAttrs ...attribute.KeyValue,
) ptrace.Traces {
	return generateTracesWithAttributes(cache, svc, envResourceAttrs, nodeMeta, spans, reporterName, attrSelector, extraResAttrs...)
}

func generateTracesWithAttributes(
	cache *expirable2.LRU[svc.UID, []attribute.KeyValue],
	svc *svc.Attrs,
	envResourceAttrs []attribute.KeyValue,
	nodeMeta *metadata.NodeMeta,
	spans []TraceSpanAndAttributes,
	reporterName string,
	attrSelector attributes.Selection,
	extraResAttrs ...attribute.KeyValue,
) ptrace.Traces {
	traces := ptrace.NewTraces()
	rs := traces.ResourceSpans().AppendEmpty()
	rs.SetSchemaUrl(attr.OBISchemaURL)
	resourceAttrs := TraceAppResourceAttrs(cache, nodeMeta, svc)
	resourceAttrs = append(resourceAttrs, envResourceAttrs...)
	resourceAttrs = otelcfg.FilterResourceAttrs(resourceAttrs, attrSelector)
	resourceAttrsMap := AttrsToMap(resourceAttrs)
	extraResAttrs = otelcfg.FilterResourceAttrs(extraResAttrs, attrSelector)
	addAttrsToMap(extraResAttrs, resourceAttrsMap)
	resourceAttrsMap.MoveTo(rs.Resource().Attributes())

	var ss ptrace.ScopeSpans
	hasScope := false

	for _, spanWithAttributes := range spans {
		span := spanWithAttributes.Span
		attrs := spanWithAttributes.Attributes

		if len(span.ManualOTelJSON) > 0 {
			if err := appendManualOTelJSON(rs, span.ManualOTelJSON); err != nil {
				slog.Error("dropping invalid Go Auto SDK span payload", "error", err)
			}
			continue
		}

		if !hasScope {
			ss = rs.ScopeSpans().AppendEmpty()
			ss.SetSchemaUrl(attr.OBISchemaURL)
			ss.Scope().SetName(reporterName)
			ss.Scope().SetVersion(attr.TelemetryDistroVersion())
			hasScope = true
		}

		t := span.Timings()
		start := spanStartTime(t)
		hasSubSpans := t.Start.After(start) && !spanWithAttributes.DisableRequestPhaseSpans

		traceID := pcommon.TraceID(span.TraceID)
		spanID := pcommon.SpanID(idgen.RandomSpanID())
		// This should never happen
		if traceID.IsEmpty() {
			traceID = pcommon.TraceID(idgen.RandomTraceID())
		}
		flags := exportedFlags(span, spanWithAttributes.RecordOnly)

		if hasSubSpans {
			createSubSpans(span, spanID, traceID, flags, &ss, t)
		} else if span.SpanID.IsValid() {
			spanID = pcommon.SpanID(span.SpanID)
		}

		// Create a parent span for the whole request session
		s := ss.Spans().AppendEmpty()
		s.SetName(attributes.SanitizeUTF8(span.TraceName()))
		s.SetKind(ptrace.SpanKind(spanKind(span)))
		s.SetStartTimestamp(pcommon.NewTimestampFromTime(start))

		// Set trace and span IDs
		s.SetSpanID(spanID)
		s.SetTraceID(traceID)
		s.SetFlags(flags)
		if span.ParentSpanID.IsValid() {
			s.SetParentSpanID(pcommon.SpanID(span.ParentSpanID))
		}

		// Set span attributes
		m := AttrsToMap(attrs)
		// db.response.error is not a spec attribute, we use it only for
		// populating the span status message if it's allowed
		// we fetch it's value and remove it from the final span attributes
		var dbResponseError string
		if dbErr, ok := m.Get(string(attr.DBResponseError.OTEL())); ok {
			dbResponseError = request.SpanDBStatusMessage(span, dbErr.AsString())
		}
		m.Remove(string(attr.DBResponseError.OTEL()))
		var genAIResponseErrorSelected bool
		if control, ok := m.Get(string(genAIResponseErrorControlKey)); ok {
			genAIResponseErrorSelected = control.Type() == pcommon.ValueTypeBool && control.Bool()
		}
		m.Remove(string(genAIResponseErrorControlKey))
		m.MoveTo(s.Attributes())

		// Set status code
		statusCode := CodeToStatusCode(request.SpanStatusCode(span))
		s.Status().SetCode(statusCode)
		var statusMessage string
		if span.IsDBSpan() {
			statusMessage = dbResponseError
		} else {
			statusMessage = request.SpanStatusMessage(span)
			if statusMessage == "" &&
				statusCode == ptrace.StatusCodeError &&
				genAIResponseErrorSelected {
				statusMessage = genAIResponseErrorMessage(span)
			}
		}
		if statusMessage != "" {
			s.Status().SetMessage(attributes.SanitizeUTF8(statusMessage))
		}
		if !hasSubSpans {
			appendSpanLinks(s, span.Links)
		}
		s.SetEndTimestamp(pcommon.NewTimestampFromTime(t.End))
	}
	return traces
}

func appendManualOTelJSON(rs ptrace.ResourceSpans, payload []byte) error {
	var unmarshaler ptrace.JSONUnmarshaler
	traces, err := unmarshaler.UnmarshalTraces(payload)
	if err != nil {
		return fmt.Errorf("decode Go Auto SDK span payload: %w", err)
	}

	resourceSpans := traces.ResourceSpans()
	if resourceSpans.Len() != 1 {
		return fmt.Errorf("invalid Go Auto SDK span payload: contains %d resource spans", resourceSpans.Len())
	}

	scopeSpans := resourceSpans.At(0).ScopeSpans()
	if scopeSpans.Len() != 1 {
		return fmt.Errorf("invalid Go Auto SDK span payload: contains %d scope spans", scopeSpans.Len())
	}
	spans := scopeSpans.At(0).Spans()
	if spans.Len() != 1 {
		return fmt.Errorf("invalid Go Auto SDK span payload: contains %d spans", spans.Len())
	}
	span := spans.At(0)
	if span.TraceID().IsEmpty() || span.SpanID().IsEmpty() {
		return errors.New("invalid Go Auto SDK span payload: invalid span metadata")
	}
	start := span.StartTimestamp()
	end := span.EndTimestamp()
	if start == 0 || end == 0 || end < start || uint64(end-start) > math.MaxInt64 ||
		start > math.MaxInt64 || end > math.MaxInt64 {
		return errors.New("invalid Go Auto SDK span payload: invalid timestamps")
	}
	switch span.Status().Code() {
	case ptrace.StatusCodeUnset, ptrace.StatusCodeOk, ptrace.StatusCodeError:
	default:
		return errors.New("invalid Go Auto SDK span payload: invalid status")
	}
	span.SetKind(ptrace.SpanKind(trace2.ValidateSpanKind(trace2.SpanKind(span.Kind()))))

	dst := rs.ScopeSpans().AppendEmpty()
	scopeSpans.At(0).CopyTo(dst)
	return nil
}

func SpanDiscarded(span *request.Span, is instrumentations.InstrumentationSelection) bool {
	return request.IgnoreTraces(span) || span.Service.ExportsOTelTraces() || !acceptSpan(is, span)
}

// exportedFlags are the W3C trace flags of an exported span: exporting it means
// it was sampled, unless the sampler only asked for it to be recorded
func exportedFlags(span *request.Span, recordOnly bool) uint32 {
	return uint32(trace2.TraceFlags(span.TraceFlags).WithSampled(!recordOnly))
}

// createSubSpans creates the internal spans for a request.Span
func createSubSpans(span *request.Span, parentSpanID pcommon.SpanID, traceID pcommon.TraceID, flags uint32, ss *ptrace.ScopeSpans, t request.Timings) {
	// Create a child span showing the queue time
	spQ := ss.Spans().AppendEmpty()
	spQ.SetName("in queue")
	spQ.Attributes().PutStr(string(attr.OBIRequestPhase.OTEL()), "queue")
	spQ.SetStartTimestamp(pcommon.NewTimestampFromTime(t.RequestStart))
	spQ.SetKind(ptrace.SpanKindInternal)
	spQ.SetEndTimestamp(pcommon.NewTimestampFromTime(t.Start))
	spQ.SetTraceID(traceID)
	spQ.SetSpanID(pcommon.SpanID(idgen.RandomSpanID()))
	spQ.SetParentSpanID(parentSpanID)
	spQ.SetFlags(flags)

	// Create a child span showing the processing time
	spP := ss.Spans().AppendEmpty()
	spP.SetName("processing")
	spP.Attributes().PutStr(string(attr.OBIRequestPhase.OTEL()), "processing")
	spP.SetStartTimestamp(pcommon.NewTimestampFromTime(t.Start))
	spP.SetKind(ptrace.SpanKindInternal)
	spP.SetEndTimestamp(pcommon.NewTimestampFromTime(t.End))
	spP.SetTraceID(traceID)
	if span.SpanID.IsValid() {
		spP.SetSpanID(pcommon.SpanID(span.SpanID))
	} else {
		spP.SetSpanID(pcommon.SpanID(idgen.RandomSpanID()))
	}
	spP.SetParentSpanID(parentSpanID)
	spP.SetFlags(flags)
	appendSpanLinks(spP, span.Links)
}

func appendSpanLinks(dst ptrace.Span, links []request.SpanLink) {
	for _, spanLink := range links {
		if !spanLink.TraceID.IsValid() || !spanLink.SpanID.IsValid() {
			continue
		}

		link := dst.Links().AppendEmpty()
		link.SetTraceID(pcommon.TraceID(spanLink.TraceID))
		link.SetSpanID(pcommon.SpanID(spanLink.SpanID))
		link.SetFlags(uint32(spanLink.TraceFlags))
	}
}

var emptyUID = svc.UID{}

func TraceAppResourceAttrs(cache *expirable2.LRU[svc.UID, []attribute.KeyValue], nodeMeta *metadata.NodeMeta, service *svc.Attrs) []attribute.KeyValue {
	// TODO: remove?
	if service.UID == emptyUID {
		return otelcfg.GetAppResourceAttrs(nodeMeta, service)
	}

	attrs, ok := cache.Get(service.UID)
	if ok {
		return attrs
	}
	attrs = otelcfg.GetAppResourceAttrs(nodeMeta, service)
	cache.Add(service.UID, attrs)

	return attrs
}

// AttrsToMap converts a slice of attribute.KeyValue to a pcommon.Map
func AttrsToMap(attrs []attribute.KeyValue) pcommon.Map {
	m := pcommon.NewMap()
	addAttrsToMap(attrs, m)
	return m
}

// keys and values can hold captured bytes: one invalid UTF-8 string makes a receiver reject the whole export
func addAttrsToMap(attrs []attribute.KeyValue, dst pcommon.Map) {
	dst.EnsureCapacity(dst.Len() + len(attrs))
	for _, attr := range attrs {
		key := attributes.SanitizeUTF8(string(attr.Key))
		switch attr.Value.Type() {
		case attribute.STRING:
			dst.PutStr(key, attributes.SanitizeUTF8(attr.Value.AsString()))
		case attribute.INT64:
			dst.PutInt(key, attr.Value.AsInt64())
		case attribute.FLOAT64:
			dst.PutDouble(key, attr.Value.AsFloat64())
		case attribute.BOOL:
			dst.PutBool(key, attr.Value.AsBool())
		case attribute.STRINGSLICE:
			s := dst.PutEmptySlice(key)
			for _, val := range attr.Value.AsStringSlice() {
				s.AppendEmpty().SetStr(attributes.SanitizeUTF8(val))
			}
		}
	}
}

// CodeToStatusCode converts a codes.Code to a ptrace.StatusCode
func CodeToStatusCode(code string) ptrace.StatusCode {
	switch code {
	case request.StatusCodeUnset:
		return ptrace.StatusCodeUnset
	case request.StatusCodeError:
		return ptrace.StatusCodeError
	case request.StatusCodeOk:
		return ptrace.StatusCodeOk
	}
	return ptrace.StatusCodeUnset
}

func acceptSpan(is instrumentations.InstrumentationSelection, span *request.Span) bool {
	switch span.Type {
	case request.EventTypeManualSpan, request.EventTypeFailedConnect:
		return true
	case request.EventTypeGPUCudaKernelLaunch,
		request.EventTypeGPUCudaGraphLaunch,
		request.EventTypeGPUCudaMalloc,
		request.EventTypeGPUCudaMemcpy,
		request.EventTypeGPUCudaFree,
		request.EventTypeGPUCudaMemset,
		request.EventTypeGPUCudaStreamCreate,
		request.EventTypeGPUCudaStreamDestroy,
		request.EventTypeGPUCudaEventRecord,
		request.EventTypeGPUCudaEventSynchronize,
		request.EventTypeGPUCudaStreamSynchronize,
		request.EventTypeGPUCudaDeviceSynchronize,
		request.EventTypeGPUCudaHostRegister:
		// GPU events currently feed metrics only.
		return false
	}

	instrumentation, ok := span.Type.Instrumentation()
	return ok && is.Enabled(instrumentation)
}

var (
	messagingSystemMQTT = attribute.String(string(attr.MessagingSystem), "mqtt")
	messagingSystemNATS = attribute.String(string(attr.MessagingSystem), "nats")
	messagingSystemAMQP = attribute.String(string(attr.MessagingSystem), "amqp")
	spanMetricsSkip     = attribute.Bool(string(attr.SkipSpanMetrics), true)
)

// mcpAttributes returns MCP span attributes following the OTEL MCP semantic conventions.
// Tool call arguments and results are gated behind their own optionalAttrs
// because they may be large or contain sensitive data.
func mcpAttributes(span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	mcp := span.MCP()
	if mcp == nil {
		return nil
	}
	attrs := []attribute.KeyValue{
		attribute.String(string(attr.MCPMethodName), mcp.Method),
	}
	attrs = appendIfSet(attrs, attr.GenAIOperationName.OTEL().String, mcp.GenAIOperationName())
	if mcp.ToolName != "" {
		attrs = append(attrs, attribute.String(string(attr.GenAIToolName), mcp.ToolName))
	}
	if mcp.ToolType != "" {
		attrs = append(attrs, attribute.String(string(attr.GenAIToolType), mcp.ToolType))
	}
	if _, ok := optionalAttrs[attr.GenAIToolCallArguments]; ok && mcp.ToolCallArguments != "" {
		attrs = append(attrs, attribute.String(string(attr.GenAIToolCallArguments), mcp.ToolCallArguments))
	}
	if _, ok := optionalAttrs[attr.GenAIToolCallResult]; ok && mcp.ToolCallResult != "" {
		attrs = append(attrs, attribute.String(string(attr.GenAIToolCallResult), mcp.ToolCallResult))
	}
	if mcp.ResourceURI != "" {
		attrs = append(attrs, attribute.String(string(attr.MCPResourceURI), mcp.ResourceURI))
	}
	if mcp.PromptName != "" {
		attrs = append(attrs, attribute.String(string(attr.GenAIPromptName), mcp.PromptName))
	}
	if mcp.SessionID != "" {
		attrs = append(attrs, attribute.String(string(attr.MCPSessionID), mcp.SessionID))
	}
	if mcp.ProtocolVer != "" {
		attrs = append(attrs, attribute.String(string(attr.MCPProtocolVersion), mcp.ProtocolVer))
	}
	if mcp.RequestID != "" {
		attrs = append(attrs, attribute.String(string(attr.JSONRPCRequestID), mcp.RequestID))
	}
	if mcp.ErrorCode != 0 {
		attrs = append(attrs, attribute.String(string(attr.RPCResponseStatusCode), strconv.Itoa(mcp.ErrorCode)))
	}
	return attrs
}

// genAIOperationName reports the operation a GenAI span describes, falling back
// to the unknown-operation marker. The attribute is required on every GenAI
// carrier, and an empty string would satisfy presence while carrying nothing.
func genAIOperationName(name string) string {
	if name == "" {
		return request.OtherOperationName
	}

	return name
}

func grpcMethodAttributes(span *request.Span) []attribute.KeyValue {
	method, original := request.GRPCMethod(span)
	attrs := []attribute.KeyValue{semconv.RPCMethod(method)}

	return appendIfSet(attrs, semconv.RPCMethodOriginal, original)
}

// jsonRPCAttributes returns JSON-RPC span attributes following the OTEL RPC semantic conventions.
func jsonRPCAttributes(span *request.Span) []attribute.KeyValue {
	if span.SubType != request.HTTPSubtypeJSONRPC || span.JSONRPC == nil {
		return nil
	}
	rpc := span.JSONRPC
	qualified := rpc.QualifiedMethod()
	attrs := []attribute.KeyValue{
		semconv.RPCSystemNameJSONRPC,
		semconv.RPCMethod(qualified),
		attribute.String(string(attr.JSONRPCProtocolVersion), rpc.Version),
	}
	if qualified != rpc.Method {
		attrs = append(attrs, semconv.RPCMethodOriginal(rpc.Method))
	}
	if rpc.RequestID != "" {
		attrs = append(attrs, attribute.String(string(attr.JSONRPCRequestID), rpc.RequestID))
	}
	if rpc.ErrorCode != 0 {
		attrs = append(attrs, attribute.String(string(attr.RPCResponseStatusCode), strconv.Itoa(rpc.ErrorCode)))
	}
	return attrs
}

// httpHeaderAttributes converts extracted HTTP headers to OTel span attributes.
func httpHeaderAttributes(span *request.Span) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, len(span.RequestHeaders)+len(span.ResponseHeaders))
	for name, values := range span.RequestHeaders {
		attrs = append(attrs, attribute.StringSlice(attr.HTTPRequestHeaderKey(name), values))
	}
	for name, values := range span.ResponseHeaders {
		attrs = append(attrs, attribute.StringSlice(attr.HTTPResponseHeaderKey(name), values))
	}
	return attrs
}

// httpBodyContentAttributes converts extracted HTTP body content to OTel span attributes.
func httpBodyContentAttributes(span *request.Span) []attribute.KeyValue {
	var attrs []attribute.KeyValue
	if span.RequestBodyContent != "" {
		attrs = append(attrs, attribute.String(string(attr.HTTPRequestBodyContent), span.RequestBodyContent))
	}
	if span.ResponseBodyContent != "" {
		attrs = append(attrs, attribute.String(string(attr.HTTPResponseBodyContent), span.ResponseBodyContent))
	}
	return attrs
}

func genAIUsageAttributes(span *request.Span) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, 2)
	if tokens, reported := span.GenAIInputTokenCount(); reported {
		attrs = append(attrs, obiconv.GenAIUsageInputTokensKey.Int(tokens))
	}
	if tokens, reported := span.GenAIOutputTokenCount(); reported {
		attrs = append(attrs, obiconv.GenAIUsageOutputTokensKey.Int(tokens))
	}
	return attrs
}

func appendGenAITokenCount(attrs []attribute.KeyValue, key attribute.Key, count request.TokenCount) []attribute.KeyValue {
	if tokens, reported := count.Get(); reported {
		return append(attrs, key.Int(tokens))
	}
	return attrs
}

func messagingOperationAttrs(method string) []attribute.KeyValue {
	if method == "" {
		return nil
	}
	return []attribute.KeyValue{
		request.MessagingOperationName(method),
		request.MessagingOperationType(request.MessagingOperationTypeOf(method)),
	}
}

func appendMessagingSubscription(attrs []attribute.KeyValue, span *request.Span) []attribute.KeyValue {
	if span.MessagingInfo == nil {
		return attrs
	}
	attrs = appendIfSet(attrs, semconv.MessagingDestinationSubscriptionName, span.MessagingInfo.SubscriptionName)
	return appendIfSet(attrs, request.MessagingConsumerGroupName, span.MessagingInfo.ConsumerGroup)
}

type httpTransportScope int

const (
	httpTransportAll httpTransportScope = iota
	httpTransportRequestOnly
	httpTransportNone
)

// httpClientTransportScope decides how much of the HTTP exchange a client span
// describes alongside its own convention. It is deliberately default-deny: a
// new subtype sheds the HTTP attributes unless it is listed here, so adding a
// protocol needs no change unless its span group requires them. Elasticsearch
// is the exception — `span.db.elasticsearch.client` marks `url.full` and
// `http.request.method` as required.
func httpClientTransportScope(subType int) httpTransportScope {
	switch subType {
	case request.HTTPSubtypeNone, request.HTTPSubtypeGraphQL:
		return httpTransportAll
	case request.HTTPSubtypeElasticsearch:
		return httpTransportRequestOnly
	default:
		return httpTransportNone
	}
}

// httpServerTransportScope is the server counterpart of
// httpClientTransportScope, equally default-deny: only a plain HTTP server span
// describes the HTTP exchange.
func httpServerTransportScope(subType int) httpTransportScope {
	if subType == request.HTTPSubtypeNone {
		return httpTransportAll
	}

	return httpTransportNone
}

// httpTransportScopeOf reports the transport scope of an HTTP span, and
// httpTransportNone for any other span.
func httpTransportScopeOf(span *request.Span) httpTransportScope {
	switch span.Type {
	case request.EventTypeHTTP:
		return httpServerTransportScope(span.SubType)
	case request.EventTypeHTTPClient:
		return httpClientTransportScope(span.SubType)
	default:
		return httpTransportNone
	}
}

func sqlQueryText(statement string, kind request.SQLKind, sanitize bool) string {
	if !sanitize {
		return statement
	}
	return sqlprune.SanitizeSQL(statement, kind)
}

func redisQueryText(span *request.Span, sanitize bool) string {
	if !sanitize {
		return span.Path
	}
	return span.DBQueryTextSanitized
}

func sqlppQueryText(statement string, sanitize bool) string {
	if !sanitize {
		return statement
	}
	return sqlprune.SanitizeSQLPP(statement)
}

func elasticsearchQueryText(body string, sanitize bool) string {
	if !sanitize {
		return body
	}
	return sanitizeElasticsearchBody(body)
}

// appendIfSet reports an attribute only when the parser determined a value for
// it. OTLP has no absent value, so emitting the key with an empty string would
// assert that the value is empty rather than unknown. It takes a string
// constructor, so an attribute whose zero value is a real value cannot be
// passed to it by mistake.
func appendIfSet(attrs []attribute.KeyValue, f func(string) attribute.KeyValue, val string) []attribute.KeyValue {
	if val == "" {
		return attrs
	}

	return append(attrs, f(val))
}

// appendElasticsearchPathParameters records the URL path parameters OBI maps,
// keyed by their Elasticsearch API specification names. The index parameter
// carries the same value as db.collection.name.
func appendElasticsearchPathParameters(attrs []attribute.KeyValue, es *request.Elasticsearch) []attribute.KeyValue {
	if es.DBCollectionName != "" {
		attrs = append(attrs, semconv.DBOperationParameter("index", es.DBCollectionName))
	}
	if es.DocumentID != "" {
		attrs = append(attrs, semconv.DBOperationParameter("id", es.DocumentID))
	}
	return attrs
}

// appendHTTPResponseStatus reports the status only when one was seen: semconv requires
// http.response.status_code "if and only if one was received/sent".
func appendHTTPResponseStatus(attrs []attribute.KeyValue, span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if span.ResponseObservation == request.ResponseParsed {
		return append(attrs, request.HTTPResponseStatusCode(span.Status))
	}

	if _, ok := optionalAttrs[attr.OBIHTTPResponseObserved]; !ok {
		return attrs
	}

	return append(attrs, attribute.Bool(string(attr.OBIHTTPResponseObserved), false))
}

func appendHTTPRequestBodySize(attrs []attribute.KeyValue, span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if _, ok := optionalAttrs[attr.HTTPRequestBodySize]; !ok {
		return attrs
	}

	return append(attrs, request.HTTPRequestBodySize(int(span.RequestBodyLength())))
}

func appendHTTPResponseBodySize(attrs []attribute.KeyValue, span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if _, ok := optionalAttrs[attr.HTTPResponseBodySize]; !ok {
		return attrs
	}

	return append(attrs, request.HTTPResponseBodySize(span.ResponseBodyLength()))
}

func appendURLTemplate(attrs []attribute.KeyValue, span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if _, ok := optionalAttrs[attr.HTTPUrlTemplate]; !ok {
		return attrs
	}

	return appendIfSet(attrs, semconv.URLTemplate, span.Route)
}

func appendPeerService(attrs []attribute.KeyValue, span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	if _, ok := optionalAttrs[attr.ServicePeerName]; !ok {
		return attrs
	}

	return appendIfSet(attrs, request.PeerService, request.PeerServiceFromSpan(span))
}

// httpSpanAttrsCap is enough for the attributes of a typical HTTP span.
const httpSpanAttrsCap = 16

//nolint:cyclop
func traceAttributesSelectorInternal(span *request.Span, optionalAttrs map[attr.Name]struct{}, redactSet map[string]struct{}, sanitizeDBQueryText bool, replacement string) []attribute.KeyValue {
	var attrs []attribute.KeyValue

	switch span.Type {
	case request.EventTypeHTTP:
		attrs = append(make([]attribute.KeyValue, 0, httpSpanAttrsCap), request.ServerPort(span.HostPort))
		attrs = appendIfSet(attrs, request.ClientAddr, request.PeerAsClient(span))
		host := request.HostWithoutPort(request.HostFromSchemeHost(span))

		if span.RequestAuthority != "" {
			host = request.HostWithoutPort(span.RequestAuthority)
		}
		attrs = appendIfSet(attrs, request.ServerAddr, host)

		if httpServerTransportScope(span.SubType) == httpTransportAll {
			attrs = appendHTTPRequestBodySize(attrs, span, optionalAttrs)
			attrs = appendHTTPResponseBodySize(attrs, span, optionalAttrs)
			attrs = appendHTTPResponseStatus(attrs, span, optionalAttrs)
			attrs = append(attrs, httpMethodAttributes(span.Method, optionalAttrs)...)
			attrs = appendIfSet(attrs, request.HTTPUrlPath, span.Path)
			attrs = appendIfSet(attrs, semconv.URLScheme, request.HTTPScheme(span))
			attrs = appendIfSet(attrs, semconv.HTTPRoute, span.Route)
			if _, ok := optionalAttrs[attr.HTTPUrlQuery]; ok {
				if idx := strings.IndexByte(span.FullPath, '?'); idx >= 0 {
					attrs = appendIfSet(attrs, request.HTTPUrlQuery, scrubQuery(span.FullPath[idx+1:], redactSet, replacement))
				}
			}
			attrs = append(attrs, httpHeaderAttributes(span)...)
		}

		if span.SubType == request.HTTPSubtypeGraphQL && span.GraphQL != nil {
			if _, ok := optionalAttrs[attr.GraphQLDocument]; ok {
				attrs = appendIfSet(attrs, semconv.GraphQLDocument, span.GraphQL.Document)
			}
			attrs = appendIfSet(attrs, semconv.GraphQLOperationName, span.GraphQL.OperationName)
			attrs = appendIfSet(attrs, request.GraphqlOperationType, span.GraphQL.OperationType)
		}
		attrs = append(attrs, mcpAttributes(span, optionalAttrs)...)
		attrs = append(attrs, jsonRPCAttributes(span)...)
		attrs = append(attrs, httpBodyContentAttributes(span)...)
	case request.EventTypeGRPC:
		attrs = grpcMethodAttributes(span)
		attrs = append(attrs,
			semconv.RPCSystemNameGRPC,
			request.ServerPort(span.HostPort),
		)
		attrs = appendIfSet(attrs, request.ClientAddr, request.PeerAsClient(span))
		attrs = appendIfSet(attrs, request.ServerAddr, request.SpanHost(span))
		// GRPCStatusCodeString returns "" for statuses outside the gRPC enum
		// (e.g. an HTTP code that leaked through protocol detection): omit
		// the attribute instead of inventing a value.
		attrs = appendIfSet(attrs, attr.RPCResponseStatusCode.OTEL().String, request.GRPCStatusCodeString(span.Status))
	case request.EventTypeHTTPClient:
		// SQL++ spans should only have DB attributes, not HTTP attributes
		if span.SubType == request.HTTPSubtypeSQLPP {
			attrs = []attribute.KeyValue{
				request.ServerPort(span.HostPort),
				request.DBSystemName(span.DBSystem),
			}
			attrs = appendPeerService(attrs, span, optionalAttrs)
			attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
			attrs = appendIfSet(attrs, request.DBCollectionName, span.Route)
			attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
			if _, ok := optionalAttrs[attr.DBQueryText]; ok {
				attrs = appendIfSet(attrs, request.DBQueryText, sqlppQueryText(span.Statement, sanitizeDBQueryText))
			}
			attrs = appendIfSet(attrs, request.DBOperationName, span.Method)
			if span.DBError.ErrorCode != "" {
				attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.DBError.ErrorCode)
				attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.DBError.Description)...)
			}
			break
		}

		host := request.HTTPClientHost(span)
		scheme := request.HTTPScheme(span)
		urlPath := span.Path
		if span.FullPath != "" {
			urlPath = span.FullPath
		}
		// Scrub sensitive query parameters from url.full.
		var scrubbedQS string
		if idx := strings.IndexByte(urlPath, '?'); idx >= 0 {
			if qs := scrubQuery(urlPath[idx+1:], redactSet, replacement); qs != "" {
				urlPath = urlPath[:idx+1] + qs
				scrubbedQS = qs
			} else {
				urlPath = urlPath[:idx]
			}
		}
		url := urlPath
		if span.HasOriginalHost() {
			url = request.URLFull(scheme, host, urlPath)
		}

		transport := httpClientTransportScope(span.SubType)

		attrs = append(make([]attribute.KeyValue, 0, httpSpanAttrsCap), request.ServerPort(span.HostPort))
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostWithoutPort(host))
		attrs = appendPeerService(attrs, span, optionalAttrs)

		if transport != httpTransportNone {
			attrs = appendIfSet(attrs, request.HTTPUrlFull, url)
			attrs = append(attrs, httpMethodAttributes(span.Method, optionalAttrs)...)
		}

		if transport == httpTransportAll {
			attrs = appendHTTPResponseStatus(attrs, span, optionalAttrs)
			attrs = appendIfSet(attrs, semconv.URLScheme, scheme)
			attrs = appendURLTemplate(attrs, span, optionalAttrs)
			attrs = appendHTTPRequestBodySize(attrs, span, optionalAttrs)
			attrs = appendHTTPResponseBodySize(attrs, span, optionalAttrs)
			if scrubbedQS != "" {
				if _, ok := optionalAttrs[attr.HTTPUrlQuery]; ok {
					attrs = append(attrs, request.HTTPUrlQuery(scrubbedQS))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeElasticsearch && span.Elasticsearch != nil {
			attrs = appendIfSet(attrs, request.DBCollectionName, span.Elasticsearch.DBCollectionName)
			attrs = appendElasticsearchPathParameters(attrs, span.Elasticsearch)
			attrs = appendIfSet(attrs, request.ElasticsearchNodeName, span.Elasticsearch.NodeName)
			attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
			if _, ok := optionalAttrs[attr.DBQueryText]; ok {
				attrs = appendIfSet(attrs, request.DBQueryText, elasticsearchQueryText(span.Elasticsearch.DBQueryText, sanitizeDBQueryText))
			}
			attrs = appendIfSet(attrs, request.DBOperationName, span.Elasticsearch.DBOperationName)
			attrs = appendIfSet(attrs, request.DBSystemName, span.Elasticsearch.DBSystemName)
			attrs = appendHTTPResponseBodySize(attrs, span, optionalAttrs)
			// Semconv defines this as the HTTP code the cluster returned, and
			// requires it only when a response was received.
			if span.Status != 0 {
				attrs = append(attrs, request.DBResponseStatusCode(strconv.Itoa(span.Status)))
			}
		}

		if span.SubType == request.HTTPSubtypeAWSS3 && span.AWS != nil {
			s3 := span.AWS.S3
			attrs = append(attrs, request.RPCSystem(request.RPCSystemAWSAPI))
			attrs = appendIfSet(attrs, semconv.RPCMethod, request.S3RPCMethod(s3.Method))
			attrs = appendIfSet(attrs, semconv.CloudRegion, s3.Meta.Region)
			attrs = appendIfSet(attrs, semconv.AWSRequestID, s3.Meta.RequestID)
			attrs = appendIfSet(attrs, request.AWSExtendedRequestID, s3.Meta.ExtendedRequestID)
			attrs = appendIfSet(attrs, semconv.AWSS3Bucket, s3.Bucket)
			attrs = appendIfSet(attrs, semconv.AWSS3Key, s3.Key)
		}

		if span.SubType == request.HTTPSubtypeAWSSQS && span.AWS != nil {
			sqs := span.AWS.SQS
			attrs = append(attrs, attr.MessagingSystem.OTEL().String(obiconv.MessagingSystemAWSSQS))
			attrs = appendIfSet(attrs, request.MessagingOperationName, sqs.OperationName)
			// messaging.operation.type is a semconv enum: omit it instead of
			// emitting an empty (invalid) variant when the type is unknown.
			attrs = appendIfSet(attrs, request.MessagingOperationType, sqs.OperationType)
			attrs = appendIfSet(attrs, request.MessagingDestinationName, sqs.Destination)
			attrs = appendIfSet(attrs, request.MessagingMessageID, sqs.MessageID)
			attrs = appendIfSet(attrs, semconv.CloudRegion, sqs.Meta.Region)
			attrs = appendIfSet(attrs, semconv.AWSRequestID, sqs.Meta.RequestID)
			attrs = appendIfSet(attrs, request.AWSSQSQueueURL, sqs.QueueURL)
		}

		if span.SubType == request.HTTPSubtypeAWSSNS && span.AWS != nil {
			sns := span.AWS.SNS
			attrs = append(attrs, attr.MessagingSystem.OTEL().String(obiconv.MessagingSystemAWSSNS))
			attrs = appendIfSet(attrs, request.MessagingOperationName, sns.OperationName)
			attrs = appendIfSet(attrs, request.MessagingOperationType, sns.OperationType)
			if sns.TopicARN != "" {
				attrs = append(attrs, semconv.AWSSNSTopicARN(sns.TopicARN))
				attrs = appendIfSet(attrs, request.MessagingDestinationName, sns.Destination)
			}
			attrs = appendIfSet(attrs, request.MessagingMessageID, sns.MessageID)
			if sns.OperationName == "PublishBatch" && sns.BatchCount > 0 {
				attrs = append(attrs, semconv.MessagingBatchMessageCount(sns.BatchCount))
			}
			attrs = appendIfSet(attrs, semconv.AWSRequestID, sns.Meta.RequestID)
			attrs = appendIfSet(attrs, semconv.CloudRegion, sns.Meta.Region)
		}

		if span.SubType == request.HTTPSubtypeOpenAI && span.GenAI != nil && span.GenAI.OpenAI != nil {
			ai := span.GenAI.OpenAI
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(obiconv.GenAIProviderOpenAI))
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(genAIOperationName(ai.OperationName)))
			if ai.ID != "" {
				attrs = append(attrs, obiconv.GenAIResponseIDKey.String(ai.ID))
				if ai.OperationName == request.ConversationOperationName ||
					ai.OperationName == request.ChatKitSessionOperationName ||
					ai.OperationName == request.ChatKitThreadOperationName {
					attrs = append(attrs, obiconv.GenAIConversationIDKey.String(ai.ID))
				}
			}
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Request.Model)
			attrs = appendIfSet(attrs, attr.GenAIResponseModel.OTEL().String, ai.ResponseModel)
			if ai.FrequencyPenalty != 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.FrequencyPenalty))
			} else if ai.Request.FrequencyPenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.Request.FrequencyPenalty))
			}
			if ai.Temperature > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Temperature))
			} else if ai.Request.Temperature != 0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Request.Temperature))
			}
			if ai.TopP > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(ai.TopP))
			}
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if reasons := ai.GetFinishReasons(); len(reasons) > 0 {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice(reasons))
			}
			if ai.Request.MaxTokens > 0 {
				attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(ai.Request.MaxTokens))
			}
			if ai.Request.PresencePenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestPresencePenaltyKey.Float64(ai.Request.PresencePenalty))
			}
			if ai.Request.N > 1 {
				attrs = append(attrs, obiconv.GenAIRequestChoiceCountKey.Int(ai.Request.N))
			}
			if ai.Request.Stream {
				attrs = append(attrs, genAIRequestStreamKey.Bool(true))
			}
			if ai.Request.Seed != nil {
				attrs = append(attrs, obiconv.GenAIRequestSeedKey.Int(*ai.Request.Seed))
			}
			if stopSeqs := ai.Request.GetStopSequences(); len(stopSeqs) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(stopSeqs))
			}
			if ai.Usage.OutputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageReasoningOutputTokens, ai.Usage.OutputDetails.ReasoningTokens)
			}
			if ai.Usage.InputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Usage.InputDetails.CachedTokens)
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheCreationInputTokens, ai.Usage.InputDetails.CacheCreationTokens)
			}
			if ai.Request.ServiceTier != "" && ai.Request.ServiceTier != "auto" {
				attrs = appendIfSet(attrs, openAIRequestServiceTierKey.String, ai.Request.ServiceTier)
			}
			attrs = appendIfSet(attrs, openAIResponseServiceTierKey.String, ai.ServiceTier)
			attrs = appendIfSet(attrs, openAIResponseSystemFingerprintKey.String, ai.SystemFingerprint)
			attrs = appendIfSet(attrs, openAIAPITypeKey.String, ai.APIType)
			if ai.OperationName == request.DecisionOperationName {
				if _, ok := optionalAttrs[attr.OpenAIRequestQuestions]; ok {
					attrs = appendIfSet(attrs, openAIRequestQuestionsKey.String, ai.Request.GetQuestions())
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.Request.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				if ai.OperationName != request.EmbeddingOperationName {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				if ai.Request.Instructions != "" {
					attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, request.NormalizeSystemInstructions(ai.Request.Instructions))
				}
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Request.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Request.Tools))
				}
			}
			if _, ok := optionalAttrs[attr.GenAIMetadata]; ok {
				if len(ai.Metadata) > 0 {
					attrs = appendIfSet(attrs, request.Metadata, string(ai.Metadata))
				}
			}
			if ai.OperationName == request.EmbeddingOperationName {
				if dims := ai.GetEmbeddingDimensions(); dims > 0 {
					attrs = append(attrs, obiconv.GenAIEmbeddingsDimensionCountKey.Int(dims))
				}
				if ai.Request.EncodingFormat != "" {
					attrs = append(attrs, obiconv.GenAIRequestEncodingFormatsKey.StringSlice([]string{ai.Request.EncodingFormat}))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeAnthropic && span.GenAI != nil && span.GenAI.Anthropic != nil {
			ai := span.GenAI.Anthropic
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(obiconv.GenAIProviderAnthropic))
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(genAIOperationName(ai.Output.Type)))
			if ai.Output.Error != nil && ai.Output.Error.Type != "" {
				attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.Output.RequestID)
			} else if ai.Output.ID != "" {
				attrs = append(attrs, obiconv.GenAIResponseIDKey.String(ai.Output.ID))
			}
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Input.Model)
			attrs = appendIfSet(attrs, attr.GenAIResponseModel.OTEL().String, ai.Output.Model)
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if ai.Input.MaxTokens > 0 {
				attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(ai.Input.MaxTokens))
			}
			if ai.Input.Temperature != nil {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(*ai.Input.Temperature))
			}
			if ai.Input.TopP != nil {
				attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(*ai.Input.TopP))
			}
			if ai.Input.TopK > 0 {
				attrs = append(attrs, obiconv.GenAIRequestTopKKey.Float64(float64(ai.Input.TopK)))
			}
			if len(ai.Input.StopSequences) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(ai.Input.StopSequences))
			}
			if ai.Output.StopReason != "" {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice([]string{ai.Output.StopReason}))
			}
			attrs = append(attrs, genAIRequestStreamKey.Bool(ai.Input.Stream))
			attrs = appendGenAITokenCount(attrs, genAIUsageCacheCreationInputTokens, ai.Output.Usage.CacheCreationInputTokens)
			attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Output.Usage.CacheReadInputTokens)
			attrs = appendGenAITokenCount(attrs, genAIUsageReasoningOutputTokens, ai.Output.Usage.ReasoningOutputTokens)
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				if len(ai.Input.Messages) > 0 {
					attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, request.NormalizeAnthropicInput(ai.Input.Messages))
				}
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				if len(ai.Output.Content) > 0 {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, request.NormalizeAnthropicOutput(&ai.Output))
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				if ai.Input.System != "" {
					attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, request.NormalizeSystemInstructions(ai.Input.System))
				}
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Input.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Input.Tools))
				}
			}
			// add error info
		}

		if span.SubType == request.HTTPSubtypeGemini && span.GenAI != nil && span.GenAI.Gemini != nil {
			ai := span.GenAI.Gemini
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(obiconv.GenAIProviderGCPGemini))
			attrs = appendIfSet(attrs, attr.GenAIOperationName.OTEL().String, ai.OperationName())
			attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.Output.ResponseID)
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Model)
			if ai.Output.ModelVersion != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Output.ModelVersion))
			} else if ai.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Model))
			}
			if cfg := ai.Input.GenerationConfig; cfg != nil {
				if cfg.Temperature > 0.0 {
					attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(cfg.Temperature))
				}
				if cfg.TopP > 0.0 {
					attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(cfg.TopP))
				}
				if cfg.TopK > 0 {
					attrs = append(attrs, obiconv.GenAIRequestTopKKey.Float64(float64(cfg.TopK)))
				}
				if cfg.MaxOutputTokens > 0 {
					attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(cfg.MaxOutputTokens))
				}
				if cfg.FrequencyPenalty > 0.0 {
					attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(cfg.FrequencyPenalty))
				}
				if cfg.PresencePenalty > 0.0 {
					attrs = append(attrs, obiconv.GenAIRequestPresencePenaltyKey.Float64(cfg.PresencePenalty))
				}
				if len(cfg.StopSequences) > 0 {
					attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(cfg.StopSequences))
				}
				if cfg.Seed != nil {
					attrs = append(attrs, obiconv.GenAIRequestSeedKey.Int(*cfg.Seed))
				}
				if cfg.CandidateCount > 0 {
					attrs = append(attrs, obiconv.GenAIRequestChoiceCountKey.Int(cfg.CandidateCount))
				}
				if cfg.ResponseMimeType != "" {
					switch cfg.ResponseMimeType {
					case "application/json":
						attrs = append(attrs, genAIOutputTypeKey.String("json"))
					case "text/plain":
						attrs = append(attrs, genAIOutputTypeKey.String("text"))
					}
				}
			}
			attrs = append(attrs, genAIRequestStreamKey.Bool(ai.IsStream))
			attrs = append(attrs, genAIUsageAttributes(span)...)
			attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Output.UsageMetadata.CachedContentTokenCount)
			attrs = appendGenAITokenCount(attrs, genAIUsageReasoningOutputTokens, ai.Output.UsageMetadata.ThoughtsTokenCount)
			if reasons := ai.GetFinishReasons(); len(reasons) > 0 {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice(reasons))
			}
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, ai.GetSystemInstruction())
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Input.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Input.Tools))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeQwen && span.GenAI != nil && span.GenAI.Qwen != nil {
			ai := span.GenAI.Qwen
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(attr.QwenProviderName))
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(genAIOperationName(ai.OperationName)))
			attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.ID)
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Request.Model)
			if ai.ResponseModel != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.ResponseModel))
			} else if ai.Request.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Request.Model))
			}
			if ai.FrequencyPenalty != 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.FrequencyPenalty))
			} else if ai.Request.FrequencyPenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.Request.FrequencyPenalty))
			}
			if ai.Temperature > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Temperature))
			} else if ai.Request.Temperature != 0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Request.Temperature))
			}
			if ai.TopP > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(ai.TopP))
			}
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if reasons := ai.GetFinishReasons(); len(reasons) > 0 {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice(reasons))
			}
			if ai.Request.MaxTokens > 0 {
				attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(ai.Request.MaxTokens))
			}
			if ai.Request.PresencePenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestPresencePenaltyKey.Float64(ai.Request.PresencePenalty))
			}
			if ai.Request.N > 1 {
				attrs = append(attrs, obiconv.GenAIRequestChoiceCountKey.Int(ai.Request.N))
			}
			if ai.Request.Stream {
				attrs = append(attrs, genAIRequestStreamKey.Bool(true))
			}
			if ai.Request.Seed != nil {
				attrs = append(attrs, obiconv.GenAIRequestSeedKey.Int(*ai.Request.Seed))
			}
			if stopSeqs := ai.Request.GetStopSequences(); len(stopSeqs) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(stopSeqs))
			}
			if ai.Usage.OutputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageReasoningOutputTokens, ai.Usage.OutputDetails.ReasoningTokens)
			}
			if ai.Usage.InputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Usage.InputDetails.CachedTokens)
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheCreationInputTokens, ai.Usage.InputDetails.CacheCreationTokens)
			}
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.Request.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				if ai.OperationName != request.EmbeddingOperationName {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				if ai.Request.Instructions != "" {
					attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, request.NormalizeSystemInstructions(ai.Request.Instructions))
				}
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Request.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Request.Tools))
				}
			}
			if _, ok := optionalAttrs[attr.GenAIMetadata]; ok {
				if len(ai.Metadata) > 0 {
					attrs = appendIfSet(attrs, request.Metadata, string(ai.Metadata))
				}
			}
			if ai.OperationName == request.EmbeddingOperationName {
				if dims := ai.GetEmbeddingDimensions(); dims > 0 {
					attrs = append(attrs, obiconv.GenAIEmbeddingsDimensionCountKey.Int(dims))
				}
				if ai.Request.EncodingFormat != "" {
					attrs = append(attrs, obiconv.GenAIRequestEncodingFormatsKey.StringSlice([]string{ai.Request.EncodingFormat}))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeOllama && span.GenAI != nil && span.GenAI.Ollama != nil {
			ai := span.GenAI.Ollama
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(obiconv.GenAIProviderOllama))
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(genAIOperationName(ai.OperationName)))
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Request.Model)
			if ai.ResponseModel != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.ResponseModel))
			} else if ai.Request.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Request.Model))
			}
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if ai.Usage.InputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Usage.InputDetails.CachedTokens)
			}
			if reasons := ai.GetFinishReasons(); len(reasons) > 0 {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice(reasons))
			}
			if ai.Request.Stream {
				attrs = append(attrs, genAIRequestStreamKey.Bool(true))
			}
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.Request.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				if ai.OperationName != request.EmbeddingOperationName {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				if ai.Request.Instructions != "" {
					attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, request.NormalizeSystemInstructions(ai.Request.Instructions))
				}
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Request.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Request.Tools))
				}
			}
			if ai.OperationName == request.EmbeddingOperationName {
				if dims := ai.GetEmbeddingDimensions(); dims > 0 {
					attrs = append(attrs, obiconv.GenAIEmbeddingsDimensionCountKey.Int(dims))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeCohere && span.GenAI != nil && span.GenAI.Cohere != nil {
			ai := span.GenAI.Cohere
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(obiconv.GenAIProviderCohere))
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(genAIOperationName(ai.OperationName)))
			attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.ID)
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Request.Model)
			attrs = appendIfSet(attrs, attr.GenAIResponseModel.OTEL().String, span.GenAIResponseModel())
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if reasons := ai.GetFinishReasons(); len(reasons) > 0 {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice(reasons))
			}
			if ai.Request.MaxTokens > 0 {
				attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(ai.Request.MaxTokens))
			}
			if ai.Request.Temperature != 0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Request.Temperature))
			}
			if ai.TopP > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(ai.TopP))
			}
			if ai.Request.TopK > 0 {
				attrs = append(attrs, obiconv.GenAIRequestTopKKey.Float64(float64(ai.Request.TopK)))
			}
			if ai.Request.FrequencyPenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.Request.FrequencyPenalty))
			}
			if ai.Request.PresencePenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestPresencePenaltyKey.Float64(ai.Request.PresencePenalty))
			}
			if ai.Request.Seed != nil {
				attrs = append(attrs, obiconv.GenAIRequestSeedKey.Int(*ai.Request.Seed))
			}
			if stopSeqs := ai.Request.GetStopSequences(); len(stopSeqs) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(stopSeqs))
			}
			if ai.Request.Stream {
				attrs = append(attrs, genAIRequestStreamKey.Bool(true))
			}
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.Request.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Request.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Request.Tools))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeOpenAICompatible && span.GenAI != nil && span.GenAI.OpenAICompatible != nil {
			ai := span.GenAI.OpenAICompatible
			attrs = appendIfSet(attrs, attr.GenAIProviderName.OTEL().String, span.GenAIProviderName())
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(genAIOperationName(ai.OperationName)))
			attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.ID)
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Request.Model)
			if ai.ResponseModel != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.ResponseModel))
			} else if ai.Request.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Request.Model))
			}
			if ai.FrequencyPenalty != 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.FrequencyPenalty))
			} else if ai.Request.FrequencyPenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestFrequencyPenaltyKey.Float64(ai.Request.FrequencyPenalty))
			}
			if ai.Temperature > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Temperature))
			} else if ai.Request.Temperature != 0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Request.Temperature))
			}
			if ai.TopP > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(ai.TopP))
			}
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if reasons := ai.GetFinishReasons(); len(reasons) > 0 {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice(reasons))
			}
			if ai.Request.MaxTokens > 0 {
				attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(ai.Request.MaxTokens))
			}
			if ai.Request.PresencePenalty != 0 {
				attrs = append(attrs, obiconv.GenAIRequestPresencePenaltyKey.Float64(ai.Request.PresencePenalty))
			}
			if ai.Request.N > 1 {
				attrs = append(attrs, obiconv.GenAIRequestChoiceCountKey.Int(ai.Request.N))
			}
			if ai.Request.Stream {
				attrs = append(attrs, genAIRequestStreamKey.Bool(true))
			}
			if ai.Request.Seed != nil {
				attrs = append(attrs, obiconv.GenAIRequestSeedKey.Int(*ai.Request.Seed))
			}
			if stopSeqs := ai.Request.GetStopSequences(); len(stopSeqs) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(stopSeqs))
			}
			if ai.Usage.OutputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageReasoningOutputTokens, ai.Usage.OutputDetails.ReasoningTokens)
			}
			if ai.Usage.InputDetails != nil {
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Usage.InputDetails.CachedTokens)
				attrs = appendGenAITokenCount(attrs, genAIUsageCacheCreationInputTokens, ai.Usage.InputDetails.CacheCreationTokens)
			}
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.Request.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				if ai.OperationName != request.EmbeddingOperationName {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				if ai.Request.Instructions != "" {
					attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, request.NormalizeSystemInstructions(ai.Request.Instructions))
				}
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Request.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Request.Tools))
				}
			}
			if _, ok := optionalAttrs[attr.GenAIMetadata]; ok {
				if len(ai.Metadata) > 0 {
					attrs = appendIfSet(attrs, request.Metadata, string(ai.Metadata))
				}
			}
			if ai.OperationName == request.EmbeddingOperationName {
				if dims := ai.GetEmbeddingDimensions(); dims > 0 {
					attrs = append(attrs, obiconv.GenAIEmbeddingsDimensionCountKey.Int(dims))
				}
				if ai.Request.EncodingFormat != "" {
					attrs = append(attrs, obiconv.GenAIRequestEncodingFormatsKey.StringSlice([]string{ai.Request.EncodingFormat}))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeAWSBedrock && span.GenAI != nil && span.GenAI.Bedrock != nil {
			ai := span.GenAI.Bedrock
			attrs = append(attrs, attr.GenAIProviderName.OTEL().String(obiconv.GenAIProviderAWSBedrock))
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String(request.InvokeModelOperationName))
			if ai.Model != "" {
				attrs = append(attrs, attr.GenAIRequestModel.OTEL().String(ai.Model))
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Model))
			}
			if ai.Input.MaxTokens > 0 {
				attrs = append(attrs, obiconv.GenAIRequestMaxTokensKey.Int(ai.Input.MaxTokens))
			}
			if ai.Input.Temperature > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTemperatureKey.Float64(ai.Input.Temperature))
			}
			if ai.Input.TopP > 0.0 {
				attrs = append(attrs, obiconv.GenAIRequestTopPKey.Float64(ai.Input.TopP))
			}
			if ai.Input.TopK > 0 {
				attrs = append(attrs, obiconv.GenAIRequestTopKKey.Float64(float64(ai.Input.TopK)))
			}
			if len(ai.Input.StopSequences) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestStopSequencesKey.StringSlice(ai.Input.StopSequences))
			}
			attrs = append(attrs, genAIRequestStreamKey.Bool(ai.IsStream))
			attrs = append(attrs, genAIUsageAttributes(span)...)
			attrs = appendGenAITokenCount(attrs, genAIUsageCacheReadInputTokens, ai.Output.Usage.CacheReadInputTokens)
			attrs = appendGenAITokenCount(attrs, genAIUsageCacheCreationInputTokens, ai.Output.Usage.CacheWriteInputTokens)
			if stopReason := ai.GetStopReason(); stopReason != "" {
				attrs = append(attrs, obiconv.GenAIResponseFinishReasonsKey.StringSlice([]string{stopReason}))
			}
			attrs = appendIfSet(attrs, awsBedrockGuardrailIDKey.String, ai.GuardrailID)
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				if len(ai.Output.Content) > 0 {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, request.NormalizeBedrockOutput(&ai.Output))
				} else {
					attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
				}
			}
			if _, ok := optionalAttrs[attr.GenAIInstructions]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInstructions.OTEL().String, ai.GetSystemInstruction())
			}
			if _, ok := optionalAttrs[attr.GenAITools]; ok {
				if len(ai.Input.Tools) > 0 {
					attrs = appendIfSet(attrs, attr.GenAITools.OTEL().String, request.NormalizeToolDefinitions(ai.Input.Tools))
				}
			}
		}

		if span.SubType == request.HTTPSubtypeRerank && span.GenAI != nil && span.GenAI.Rerank != nil {
			ai := span.GenAI.Rerank
			attrs = appendIfSet(attrs, attr.GenAIProviderName.OTEL().String, ai.Provider)
			attrs = append(attrs, attr.GenAIOperationName.OTEL().String("rerank"))
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Input.Model)
			if ai.Output.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Output.Model))
			} else if ai.Input.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Input.Model))
			}
			attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.Output.GetID())
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if _, ok := optionalAttrs[attr.GenAIInput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIInput.OTEL().String, ai.GetInput())
			}
			if _, ok := optionalAttrs[attr.GenAIOutput]; ok {
				attrs = appendIfSet(attrs, attr.GenAIOutput.OTEL().String, ai.GetOutput())
			}
			if ai.Input.GetTopN() > 0 {
				attrs = append(attrs, attribute.Int("gen_ai.rerank.top_n", ai.Input.GetTopN()))
			}
		}

		attrs = append(attrs, mcpAttributes(span, optionalAttrs)...)

		if span.SubType == request.HTTPSubtypeEmbedding && span.GenAI != nil && span.GenAI.Embedding != nil {
			ai := span.GenAI.Embedding
			attrs = appendIfSet(attrs, attr.GenAIProviderName.OTEL().String, ai.Provider)
			attrs = appendIfSet(attrs, attr.GenAIOperationName.OTEL().String, ai.OperationName())
			model := ai.Input.Model
			if model == "" {
				model = ai.Model
			}
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, model)
			if ai.Output.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Output.Model))
			} else if model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(model))
			}
			attrs = append(attrs, genAIUsageAttributes(span)...)
			if dims := ai.Dimensions(); dims > 0 {
				attrs = append(attrs, obiconv.GenAIEmbeddingsDimensionCountKey.Int(dims))
			}
			if formats := ai.Input.EncodingFormats(); len(formats) > 0 {
				attrs = append(attrs, obiconv.GenAIRequestEncodingFormatsKey.StringSlice(formats))
			}
			if count := ai.Input.InputCount(); count > 0 {
				attrs = append(attrs, attribute.Int("gen_ai.request.embedding.input_count", count))
			}
		}

		if span.SubType == request.HTTPSubtypeRetrieval && span.GenAI != nil && span.GenAI.Retrieval != nil {
			ai := span.GenAI.Retrieval
			attrs = appendIfSet(attrs, attr.GenAIProviderName.OTEL().String, ai.Provider)
			attrs = appendIfSet(attrs, attr.GenAIOperationName.OTEL().String, ai.OperationName())
			attrs = appendIfSet(attrs, attr.GenAIRequestModel.OTEL().String, ai.Input.Model)
			if ai.Output.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Output.Model))
			} else if ai.Input.Model != "" {
				attrs = append(attrs, attr.GenAIResponseModel.OTEL().String(ai.Input.Model))
			}
			attrs = appendIfSet(attrs, obiconv.GenAIResponseIDKey.String, ai.Output.ID)
			attrs = append(attrs, genAIUsageAttributes(span)...)
			attrs = appendIfSet(attrs, obiconv.GenAIDataSourceIDKey.String, ai.GetCollection())
			if topK := ai.Input.GetTopK(); topK > 0 {
				attrs = append(attrs, obiconv.GenAIRequestTopKKey.Float64(float64(topK)))
			}
		}

		if _, selected := optionalAttrs[attr.GenAIResponseError]; selected {
			if message := genAIResponseErrorMessage(span); message != "" {
				attrs = append(attrs, genAIResponseErrorControlKey.Bool(true))
			}
		}
		attrs = append(attrs, jsonRPCAttributes(span)...)
		if transport == httpTransportAll {
			attrs = append(attrs, httpHeaderAttributes(span)...)
		}
		attrs = append(attrs, httpBodyContentAttributes(span)...)
	case request.EventTypeGRPCClient:
		attrs = grpcMethodAttributes(span)
		attrs = append(attrs,
			semconv.RPCSystemNameGRPC,
			request.ServerPort(span.HostPort),
		)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = appendPeerService(attrs, span, optionalAttrs)
		// See the EventTypeGRPC case: omit the status code attribute when the
		// span status is not a valid gRPC code.
		attrs = appendIfSet(attrs, attr.RPCResponseStatusCode.OTEL().String, request.GRPCStatusCodeString(span.Status))
	case request.EventTypeSQLClient, request.EventTypeSQLServer:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			span.DBSystemName(), // We can distinguish in the future for MySQL, Postgres etc
		}
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		if span.Type == request.EventTypeSQLClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
		if _, ok := optionalAttrs[attr.DBQueryText]; ok {
			attrs = appendIfSet(attrs, request.DBQueryText, sqlQueryText(span.Statement, request.SQLKind(span.SubType), sanitizeDBQueryText))
		}
		operation := span.Method
		if operation != "" {
			attrs = append(attrs, request.DBOperationName(operation))
			table := span.Path
			attrs = appendIfSet(attrs, request.DBCollectionName, table)
		}
		if _, ok := optionalAttrs[attr.DBQuerySummary]; ok && span.DBQuerySummary != "" {
			attrs = append(attrs, semconv.DBQuerySummary(span.DBQuerySummary))
		}
		if span.Status == 1 && span.SQLError != nil {
			attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.SQLError.ResponseStatusCode())
			attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.SQLErrorDescription())...)
		}
		attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
	case request.EventTypeRedisServer, request.EventTypeRedisClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			semconv.DBSystemNameRedis,
		}
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		if span.Type == request.EventTypeRedisClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
		operation := span.Method
		if operation != "" {
			attrs = append(attrs, request.DBOperationName(operation))
			if _, ok := optionalAttrs[attr.DBQueryText]; ok {
				attrs = appendIfSet(attrs, request.DBQueryText, redisQueryText(span, sanitizeDBQueryText))
			}
		}
		if span.Status == 1 {
			attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.DBError.ErrorCode)
			attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.DBError.Description)...)
		}
		attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
	case request.EventTypeKafkaServer, request.EventTypeKafkaClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			attr.MessagingSystem.OTEL().String(obiconv.MessagingSystemKafka),
			semconv.MessagingClientID(span.Statement),
		}
		attrs = appendIfSet(attrs, semconv.MessagingDestinationName, span.Path)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = append(attrs, messagingOperationAttrs(span.Method)...)

		if span.Type == request.EventTypeKafkaClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}

		if span.MessagingInfo != nil {
			if span.MessagingInfo.HasPartition {
				attrs = append(attrs, request.MessagingPartition(span.MessagingInfo.Partition))
				if span.Method == request.MessagingProcess {
					attrs = append(attrs, request.MessagingKafkaOffset(span.MessagingInfo.Offset))
				}
			}
			if group := span.MessagingInfo.ConsumerGroup; group != "" {
				attrs = append(attrs, request.MessagingConsumerGroupName(group))
			}
		}
	case request.EventTypeMQTTServer, request.EventTypeMQTTClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			messagingSystemMQTT,
		}
		attrs = appendIfSet(attrs, semconv.MessagingDestinationName, span.Path)
		attrs = appendIfSet(attrs, semconv.MessagingClientID, span.Statement)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = append(attrs, messagingOperationAttrs(span.Method)...)
		attrs = appendMessagingSubscription(attrs, span)

		if span.Type == request.EventTypeMQTTClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
	case request.EventTypeNATSServer, request.EventTypeNATSClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			messagingSystemNATS,
			semconv.MessagingMessageEnvelopeSize(int(span.ContentLength)),
		}
		attrs = appendIfSet(attrs, semconv.MessagingDestinationName, span.Path)
		attrs = appendIfSet(attrs, semconv.MessagingClientID, span.Statement)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = append(attrs, messagingOperationAttrs(span.Method)...)

		if span.Type == request.EventTypeNATSClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
	case request.EventTypeAMQPClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			messagingSystemAMQP,
		}
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = append(attrs, messagingOperationAttrs(span.Method)...)

		attrs = appendPeerService(attrs, span, optionalAttrs)
	case request.EventTypeISO8583Client, request.EventTypeISO8583Server:
		attrs = []attribute.KeyValue{
			semconv.NetworkProtocolName("iso8583"),
			attr.ISO8583MTI.OTEL().String(span.Method),
			attr.ISO8583DurationSource.OTEL().String(span.ISO8583DurationSource()),
		}
		if refs := span.ISO8583References; refs != nil {
			attrs = appendIfSet(attrs, attr.ISO8583STAN.OTEL().String, refs.STAN)
			attrs = appendIfSet(attrs, attr.ISO8583RRN.OTEL().String, refs.RRN)
		}
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		if span.HostPort != 0 {
			attrs = append(attrs, request.ServerPort(span.HostPort))
		}
		if span.Type == request.EventTypeISO8583Client {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
	case request.EventTypeSunRPCServer, request.EventTypeSunRPCClient:
		// https://opentelemetry.io/docs/specs/semconv/registry/attributes/onc-rpc/
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			request.RPCSystem(request.RPCSystemONCRPC),
		}
		if span.ResponseObservation == request.ResponseParsed {
			attrs = append(attrs, attr.RPCResponseStatusCode.OTEL().String(request.SunRPCResponseStatusCode(span.Status)))
		}
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = appendIfSet(attrs, semconv.RPCMethod, span.SunRPCMethodForExport())
		attrs = appendIfSet(attrs, semconv.OncRPCProgramName, span.Path)
		if span.Route != "" {
			if proc, err := strconv.Atoi(span.Route); err == nil {
				attrs = append(attrs, semconv.OncRPCProcedureNumber(proc))
			}
		}
		attrs = appendIfSet(attrs, semconv.OncRPCProcedureName, span.SunRPCProcedureNameForExport())
		if span.SubType != 0 {
			attrs = append(attrs, semconv.OncRPCVersion(span.SubType))
		}
		if span.Statement != "" {
			attrs = append(attrs, attribute.String(string(attr.OncRPCAuthFlavor), span.Statement))
		}
		if span.Type == request.EventTypeSunRPCClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
	case request.EventTypeMongoClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			semconv.DBSystemNameMongoDB,
		}
		attrs = appendPeerService(attrs, span, optionalAttrs)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		operation := span.Method
		attrs = appendIfSet(attrs, request.DBOperationName, operation)
		attrs = appendIfSet(attrs, request.DBCollectionName, span.Path)
		if span.Status == 1 {
			attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.DBError.ErrorCode)
			attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.DBError.Description)...)
		}
		attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
	case request.EventTypeCouchbaseClient:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			semconv.DBSystemNameCouchbase,
		}
		attrs = appendPeerService(attrs, span, optionalAttrs)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		operation := span.Method
		if operation != "" {
			attrs = append(attrs, request.DBOperationName(operation))
			if _, ok := optionalAttrs[attr.DBQueryText]; ok {
				attrs = appendIfSet(attrs, request.DBQueryText, span.Statement)
			}
		}
		attrs = appendIfSet(attrs, request.DBCollectionName, span.Path)
		if span.Status != 0 {
			attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.DBError.ErrorCode)
			attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.DBError.Description)...)
		}
		attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
	case request.EventTypeAerospikeClient, request.EventTypeAerospikeServer:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			request.DBSystemName("aerospike"),
		}
		attrs = appendPeerService(attrs, span, optionalAttrs)
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		attrs = appendIfSet(attrs, request.DBOperationName, span.Method)
		attrs = appendIfSet(attrs, request.DBCollectionName, span.Path)
		attrs = appendIfSet(attrs, request.DBNamespace, span.DBNamespace)
		if span.DBBatchSize > 0 {
			attrs = append(attrs, request.DBOperationBatchSize(span.DBBatchSize))
		}
		if _, ok := optionalAttrs[attr.DBQueryText]; ok {
			attrs = appendIfSet(attrs, request.DBQueryText, span.Statement)
		}
		if span.Status != 0 {
			attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.DBError.ErrorCode)
			attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.DBError.Description)...)
		}
	case request.EventTypeMemcachedClient, request.EventTypeMemcachedServer:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
			semconv.DBSystemNameMemcached,
		}
		attrs = appendIfSet(attrs, request.ServerAddr, request.HostAsServer(span))
		if span.Type == request.EventTypeMemcachedClient {
			attrs = appendPeerService(attrs, span, optionalAttrs)
		}
		if span.Method != "" {
			attrs = append(attrs, request.DBOperationName(span.Method))
			if _, ok := optionalAttrs[attr.DBQueryText]; ok {
				attrs = appendIfSet(attrs, request.DBQueryText, span.Path)
			}
		}
		if span.Status != 0 {
			attrs = appendIfSet(attrs, request.DBResponseStatusCode, span.DBError.ErrorCode)
			attrs = append(attrs, attributes.DBResponseErrorAttr(optionalAttrs, span.DBError.Description)...)
		}
	case request.EventTypeManualSpan:
		attrs = manualSpanAttributes(span)
	case request.EventTypeFailedConnect:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
		}
		attrs = appendIfSet(attrs, request.ClientAddr, request.PeerAsClient(span))
		attrs = appendIfSet(attrs, request.ServerAddr, request.SpanHost(span))
	case request.EventTypeDNS:
		attrs = []attribute.KeyValue{
			request.ServerPort(span.HostPort),
		}
		attrs = appendIfSet(attrs, request.ClientAddr, request.SpanHost(span))
		attrs = appendIfSet(attrs, request.ServerAddr, request.PeerAsClient(span))
		if answers := span.DNSAnswerList(); len(answers) > 0 {
			attrs = append(attrs, request.DNSAnswers(answers))
		}
		// Include DNSQuestionName only when selected via attribute config.
		if _, ok := optionalAttrs[attr.DNSQuestionName]; ok {
			attrs = appendIfSet(attrs, semconv.DNSQuestionName, span.Path)
		}

	}

	attrs = append(attrs, userAgentAttributes(span, optionalAttrs)...)
	attrs = append(attrs, networkPeerAttributes(span, optionalAttrs)...)

	// The protocol version describes the connection rather than the HTTP
	// exchange, so it stays on every subtype except SQL++, whose span carries
	// database attributes only.
	if span.SubType != request.HTTPSubtypeSQLPP {
		if _, ok := optionalAttrs[attr.NetworkProtocolVersion]; ok {
			attrs = appendIfSet(attrs, semconv.NetworkProtocolVersion, span.ProtoVersion.String())
		}
	}

	// A manual span may already carry a caller-supplied error.type; duplicate
	// keys are invalid OTLP.
	if _, ok := optionalAttrs[attr.ErrorType]; ok && !hasAttribute(attrs, semconv.ErrorTypeKey) {
		attrs = appendIfSet(attrs, request.ErrorType, request.SpanErrorType(span))
	}

	if _, ok := optionalAttrs[attr.SkipSpanMetrics]; ok {
		attrs = append(attrs, spanMetricsSkip)
	}

	return attrs
}

func hasAttribute(attrs []attribute.KeyValue, key attribute.Key) bool {
	for i := range attrs {
		if attrs[i].Key == key {
			return true
		}
	}

	return false
}

// networkPeerAttributes reports the socket address of the connection's remote
// end, which server.address/client.address discard when name resolution wins.
func networkPeerAttributes(span *request.Span, optionalAttrs map[attr.Name]struct{}) []attribute.KeyValue {
	var addr string
	var port int

	switch span.Type {
	case request.EventTypeHTTP, request.EventTypeGRPC,
		request.EventTypeSQLServer, request.EventTypeRedisServer,
		request.EventTypeMemcachedServer, request.EventTypeSunRPCServer,
		request.EventTypeKafkaServer, request.EventTypeMQTTServer,
		request.EventTypeNATSServer, request.EventTypeISO8583Server:
		addr, port = span.Peer, span.PeerPort
	case request.EventTypeHTTPClient, request.EventTypeGRPCClient,
		request.EventTypeSQLClient, request.EventTypeRedisClient,
		request.EventTypeMongoClient, request.EventTypeCouchbaseClient,
		request.EventTypeMemcachedClient, request.EventTypeAerospikeClient,
		request.EventTypeSunRPCClient, request.EventTypeKafkaClient,
		request.EventTypeMQTTClient, request.EventTypeNATSClient,
		request.EventTypeAMQPClient, request.EventTypeISO8583Client:
		addr, port = span.Host, span.HostPort
	default:
		return nil
	}

	if addr == "" {
		return nil
	}

	// Semconv defines this as an IP or Unix socket address. Some paths fall back
	// to the Host header, which is a name, and server.address already carries that.
	if net.ParseIP(addr) == nil {
		return nil
	}

	if _, ok := optionalAttrs[attr.NetworkPeerAddress]; !ok {
		return nil
	}

	attrs := []attribute.KeyValue{semconv.NetworkPeerAddress(addr)}
	if _, ok := optionalAttrs[attr.NetworkPeerPort]; ok && port > 0 {
		attrs = append(attrs, semconv.NetworkPeerPort(port))
	}

	return attrs
}

// TraceAttributesSelector returns the []attribute.KeyValue for a single span.
func TraceAttributesSelector(span *request.Span, optionalAttrs map[attr.Name]struct{}, redactKeys ...string) []attribute.KeyValue {
	return traceAttributesSelectorInternal(span, optionalAttrs, buildRedactSet(redactKeys), false, defaultQueryParamReplacement)
}

func removeGenAIResponseErrorControl(attrs []attribute.KeyValue) ([]attribute.KeyValue, bool) {
	for i := range attrs {
		if attrs[i].Key != genAIResponseErrorControlKey ||
			attrs[i].Value.Type() != attribute.BOOL ||
			!attrs[i].Value.AsBool() {
			continue
		}

		copy(attrs[i:], attrs[i+1:])
		attrs[len(attrs)-1] = attribute.KeyValue{}
		attrs = attrs[:len(attrs)-1]
		return attrs, true
	}

	return attrs, false
}

func genAIResponseErrorMessage(span *request.Span) string {
	if span.Type != request.EventTypeHTTPClient || span.GenAI == nil {
		return ""
	}

	switch span.SubType {
	case request.HTTPSubtypeOpenAI:
		if span.GenAI.OpenAI != nil {
			return span.GenAI.OpenAI.Error.Message
		}
	case request.HTTPSubtypeOpenAICompatible:
		if span.GenAI.OpenAICompatible != nil {
			return span.GenAI.OpenAICompatible.Error.Message
		}
	case request.HTTPSubtypeAnthropic:
		if span.GenAI.Anthropic != nil && span.GenAI.Anthropic.Output.Error != nil {
			return span.GenAI.Anthropic.Output.Error.Message
		}
	case request.HTTPSubtypeGemini:
		if span.GenAI.Gemini != nil && span.GenAI.Gemini.Output.Error != nil {
			return span.GenAI.Gemini.Output.Error.Message
		}
	case request.HTTPSubtypeQwen:
		if span.GenAI.Qwen != nil {
			return span.GenAI.Qwen.Error.Message
		}
	case request.HTTPSubtypeCohere:
		if span.GenAI.Cohere != nil {
			return span.GenAI.Cohere.Error.Message
		}
	case request.HTTPSubtypeAWSBedrock:
		if span.GenAI.Bedrock != nil {
			return span.GenAI.Bedrock.Output.ErrorMessage
		}
	case request.HTTPSubtypeRerank:
		if span.GenAI.Rerank != nil && span.GenAI.Rerank.Output.Error != nil {
			return span.GenAI.Rerank.Output.Error.Message
		}
	}

	return ""
}

func spanKind(span *request.Span) trace2.SpanKind {
	if span.Type == request.EventTypeManualSpan {
		return trace2.ValidateSpanKind(span.SpanKind)
	}

	switch span.Type {
	case request.EventTypeHTTP, request.EventTypeGRPC, request.EventTypeRedisServer, request.EventTypeSunRPCServer, request.EventTypeMemcachedServer, request.EventTypeSQLServer, request.EventTypeAerospikeServer, request.EventTypeISO8583Server:
		return trace2.SpanKindServer
	case request.EventTypeHTTPClient, request.EventTypeGRPCClient, request.EventTypeSQLClient, request.EventTypeRedisClient, request.EventTypeMongoClient, request.EventTypeCouchbaseClient, request.EventTypeMemcachedClient, request.EventTypeSunRPCClient, request.EventTypeAerospikeClient, request.EventTypeFailedConnect, request.EventTypeISO8583Client:
		return trace2.SpanKindClient
	// A messaging span is a producer, a consumer or a client, decided by the
	// operation rather than by the side OBI observed it from. Semantic
	// conventions define no server-kind messaging span, so the `*Server` event
	// types belong here rather than with the request/response protocols above.
	case request.EventTypeKafkaClient, request.EventTypeKafkaServer,
		request.EventTypeMQTTClient, request.EventTypeMQTTServer,
		request.EventTypeNATSClient, request.EventTypeNATSServer,
		request.EventTypeAMQPClient:
		if kind, ok := request.MessagingSpanKind(span.Method); ok {
			return kind
		}
	}
	return trace2.SpanKindInternal
}

func spanStartTime(t request.Timings) time.Time {
	realStart := t.RequestStart
	if t.Start.Before(realStart) {
		realStart = t.Start
	}
	return realStart
}

func manualSpanAttributes(span *request.Span) []attribute.KeyValue {
	attrs := []attribute.KeyValue{}

	if span.Statement == "" {
		return attrs
	}

	var unmarshaledAttrs []SpanAttr
	err := json.Unmarshal([]byte(span.Statement), &unmarshaledAttrs)
	if err != nil {
		fmt.Println(err)
		return attrs
	}

	for i := range unmarshaledAttrs {
		akv := unmarshaledAttrs[i]
		key := unix.ByteSliceToString(akv.Key[:])
		switch akv.Vtype {
		case uint8(attribute.BOOL):
			attrs = append(attrs, attribute.Bool(key, akv.Value[0] != 0))
		case uint8(attribute.INT64):
			v := binary.LittleEndian.Uint64(akv.Value[:8])
			attrs = append(attrs, attribute.Int(key, int(v)))
		case uint8(attribute.FLOAT64):
			v := math.Float64frombits(binary.LittleEndian.Uint64(akv.Value[:8]))
			attrs = append(attrs, attribute.Float64(key, v))
		case uint8(attribute.STRING):
			attrs = append(attrs, attribute.String(key, unix.ByteSliceToString(akv.Value[:])))
		}
	}

	return attrs
}
