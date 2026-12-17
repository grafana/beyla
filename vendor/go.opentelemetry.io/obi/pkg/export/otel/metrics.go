// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/mcpsession"
	"go.opentelemetry.io/obi/pkg/export/otel/metric"
	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func mlog() *slog.Logger {
	return slog.With("component", "otel.MetricsReporter")
}

// Span metrics and info metrics are not user-selectable: they are very specific metrics with
// an opinionated format for the Span Metrics functionality. Their names are declared in
// pkg/export/attributes so that the Prometheus exporter derives its own names from the same
// definition instead of hand-writing them a second time.
var (
	SpanMetricsRequestSizes  = attributes.SpanMetricsRequestSize.OTEL
	SpanMetricsResponseSizes = attributes.SpanMetricsResponseSize.OTEL
	TracesTargetInfo         = attributes.TracesTargetInfo.OTEL
	TargetInfo               = attributes.TargetInfo.OTEL
)

// MetricTypes contains all the supported metric type prefixes used for filtering attributes
var MetricTypes = []string{
	"http.server", "http.client",
	"rpc.server", "rpc.client",
	"db.client",
	"messaging.",
}

// MetricsReporter implements the graph node that receives request.Span
// instances and forwards them as OTEL metrics.
type MetricsReporter struct {
	ctx              context.Context
	evictions        sync.WaitGroup
	cfg              *otelcfg.MetricsConfig
	jointMetricsCfg  *perapp.GlobalMetricsConfig
	nodeMeta         metadata.NodeMeta
	attributes       *attributes.AttrSelector
	exporter         sdkmetric.Exporter
	reporters        otelcfg.ReporterPool[*svc.Attrs, *Metrics]
	systemProvider   *metric.MeterProvider
	targetInfo       instrument.Int64UpDownCounter
	tracesTargetInfo instrument.Int64UpDownCounter
	pidTracker       PidServiceTracker
	is               instrumentations.InstrumentationSelection
	targetMetrics    map[svc.UID]*TargetMetrics
	attrGetters      attributes.NamedGetters[*request.Span, attribute.KeyValue]
	spanExtraAttrs   spanMetricExtraAttrs

	// user-selected fields for each of the reported metrics
	attrHTTPDuration              []attributes.Field[*request.Span, attribute.KeyValue]
	attrHTTPClientDuration        []attributes.Field[*request.Span, attribute.KeyValue]
	attrGRPCServer                []attributes.Field[*request.Span, attribute.KeyValue]
	attrGRPCClient                []attributes.Field[*request.Span, attribute.KeyValue]
	attrDBClient                  []attributes.Field[*request.Span, attribute.KeyValue]
	attrDBServer                  []attributes.Field[*request.Span, attribute.KeyValue]
	attrMessagingPublish          []attributes.Field[*request.Span, attribute.KeyValue]
	attrMessagingProcess          []attributes.Field[*request.Span, attribute.KeyValue]
	attrHTTPRequestSize           []attributes.Field[*request.Span, attribute.KeyValue]
	attrHTTPResponseSize          []attributes.Field[*request.Span, attribute.KeyValue]
	attrHTTPClientRequestSize     []attributes.Field[*request.Span, attribute.KeyValue]
	attrHTTPClientResponseSize    []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUKernelCalls            []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUGraphCalls             []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUKernelGridSize         []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUKernelBlockSize        []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUMemoryAllocations      []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUMemoryCopies           []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUMemoryFreeBytes        []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUMemsetBytes            []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUStreamCreateCalls      []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUStreamDestroyCalls     []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUEventRecordCalls       []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUEventSynchronizeCalls  []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUStreamSynchronizeCalls []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUDeviceSynchronizeCalls []attributes.Field[*request.Span, attribute.KeyValue]
	attrGPUHostRegisterBytes      []attributes.Field[*request.Span, attribute.KeyValue]
	attrDNSLookupDuration         []attributes.Field[*request.Span, attribute.KeyValue]
	attrISO8583RequestDuration    []attributes.Field[*request.Span, attribute.KeyValue]
	attrGenAIInputTokenUsage      []attributes.Field[*request.Span, attribute.KeyValue]
	attrGenAIOutputTokenUsage     []attributes.Field[*request.Span, attribute.KeyValue]
	attrGenAIClientDuration       []attributes.Field[*request.Span, attribute.KeyValue]
	attrMCPClientDuration         []attributes.Field[*request.Span, attribute.KeyValue]
	attrMCPServerDuration         []attributes.Field[*request.Span, attribute.KeyValue]
	attrMCPClientSessionDuration  []attributes.Field[*request.Span, attribute.KeyValue]
	attrMCPServerSessionDuration  []attributes.Field[*request.Span, attribute.KeyValue]

	userAttribSelection attributes.Selection
	input               <-chan []request.Span
	processEvents       <-chan exec.ProcessEvent

	log *slog.Logger

	// testing support
	createEventMetrics func(*svc.Attrs, *TargetMetrics)
	deleteEventMetrics func(*TargetMetrics)
}

// Metrics is a set of OTEL metrics associated to a given MetricsConfig.
// There is a Metrics instance for each service/process instrumented by OBI.
type Metrics struct {
	ctx      context.Context
	cancel   context.CancelFunc
	service  *svc.Attrs
	provider *metric.MeterProvider

	// IMPORTANT! Don't forget to clean each Expirer in cleanupAllMetricsInstances method
	httpDuration           *Expirer[*request.Span, instrument.Float64Histogram, float64]
	httpClientDuration     *Expirer[*request.Span, instrument.Float64Histogram, float64]
	grpcDuration           *Expirer[*request.Span, instrument.Float64Histogram, float64]
	grpcClientDuration     *Expirer[*request.Span, instrument.Float64Histogram, float64]
	dbClientDuration       *Expirer[*request.Span, instrument.Float64Histogram, float64]
	dbServerDuration       *Expirer[*request.Span, instrument.Float64Histogram, float64]
	msgPublishDuration     *Expirer[*request.Span, instrument.Float64Histogram, float64]
	msgProcessDuration     *Expirer[*request.Span, instrument.Float64Histogram, float64]
	httpRequestSize        *Expirer[*request.Span, instrument.Float64Histogram, float64]
	httpResponseSize       *Expirer[*request.Span, instrument.Float64Histogram, float64]
	httpClientRequestSize  *Expirer[*request.Span, instrument.Float64Histogram, float64]
	httpClientResponseSize *Expirer[*request.Span, instrument.Float64Histogram, float64]
	// trace span metrics
	spanMetricsLatency           *Expirer[*request.Span, instrument.Float64Histogram, float64]
	spanMetricsCallsTotal        *Expirer[*request.Span, instrument.Int64Counter, int64]
	spanMetricsRequestSizeTotal  *Expirer[*request.Span, instrument.Float64Counter, float64]
	spanMetricsResponseSizeTotal *Expirer[*request.Span, instrument.Float64Counter, float64]
	// cuda/gpu
	gpuKernelCallsTotal            *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuGraphCallsTotal             *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuMemoryAllocsTotal           *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuMemoryFreeBytesTotal        *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuMemsetBytesTotal            *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuStreamCreateCallsTotal      *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuStreamDestroyCallsTotal     *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuEventRecordCallsTotal       *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuEventSynchronizeCallsTotal  *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuStreamSynchronizeCallsTotal *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuDeviceSynchronizeCallsTotal *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuHostRegisterBytesTotal      *Expirer[*request.Span, instrument.Int64Counter, int64]
	gpuKernelGridSize              *Expirer[*request.Span, instrument.Float64Histogram, float64]
	gpuKernelBlockSize             *Expirer[*request.Span, instrument.Float64Histogram, float64]
	gpuMemoryCopySize              *Expirer[*request.Span, instrument.Float64Histogram, float64]
	// DNS and ISO 8583
	dnsLookupDuration      *Expirer[*request.Span, instrument.Float64Histogram, float64]
	iso8583RequestDuration *Expirer[*request.Span, instrument.Float64Histogram, float64]
	// genai
	genAIInputTokenUsage  *Expirer[*request.Span, instrument.Float64Histogram, float64]
	genAIOutputTokenUsage *Expirer[*request.Span, instrument.Float64Histogram, float64]
	genAIClientDuration   *Expirer[*request.Span, instrument.Float64Histogram, float64]

	// mcp
	mcpClientOperationDuration *Expirer[*request.Span, instrument.Float64Histogram, float64]
	mcpServerOperationDuration *Expirer[*request.Span, instrument.Float64Histogram, float64]

	mcpClientSessionDuration *Expirer[*request.Span, instrument.Float64Histogram, float64]
	mcpServerSessionDuration *Expirer[*request.Span, instrument.Float64Histogram, float64]

	mcpSessions *mcpsession.Store
}

type TargetMetrics struct {
	resourceAttributes       attribute.Set
	tracesResourceAttributes attribute.Set
}

func ReportMetrics(
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	jointMetricsCfg *perapp.GlobalMetricsConfig,
	selectorCfg *attributes.SelectorConfig,
	unresolved request.UnresolvedNames,
	input *msg.Queue[[]request.Span],
	processEventCh *msg.Queue[exec.ProcessEvent],
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !(cfg.EndpointEnabled() && jointMetricsCfg.Features.AppOrSpan()) {
			return swarm.EmptyRunFunc()
		}
		otelcfg.SetupInternalOTELSDKLogger(cfg.SDKLogLevel)

		mr, err := newMetricsReporter(
			ctx,
			ctxInfo,
			cfg,
			jointMetricsCfg,
			selectorCfg,
			unresolved,
			input,
			processEventCh,
		)
		if err != nil {
			return nil, fmt.Errorf("instantiating OTEL metrics reporter: %w", err)
		}

		return mr.reportMetrics, nil
	}
}

func newMetricsReporter(
	ctx context.Context,
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	jointMetricsCfg *perapp.GlobalMetricsConfig,
	selectorCfg *attributes.SelectorConfig,
	unresolved request.UnresolvedNames,
	input *msg.Queue[[]request.Span],
	processEventCh *msg.Queue[exec.ProcessEvent],
) (_ *MetricsReporter, retErr error) {
	log := mlog()

	attribProvider, err := attributes.NewAttrSelector(ctxInfo.MetricAttributeGroups, selectorCfg)
	if err != nil {
		return nil, fmt.Errorf("attributes select: %w", err)
	}

	is := instrumentations.NewMetricInstrumentationSelection(cfg.Instrumentations)

	mr := MetricsReporter{
		ctx:                 ctx,
		cfg:                 cfg,
		jointMetricsCfg:     jointMetricsCfg,
		is:                  is,
		targetMetrics:       map[svc.UID]*TargetMetrics{},
		attributes:          attribProvider,
		nodeMeta:            ctxInfo.NodeMeta,
		input:               input.Subscribe(msg.SubscriberName("otelMetrics.InputSpans")),
		processEvents:       processEventCh.Subscribe(msg.SubscriberName("otelMetrics.ProcessEvents")),
		userAttribSelection: selectorCfg.SelectionCfg,
		log:                 mlog(),
		attrGetters:         request.SpanOTELGetters(unresolved),
	}

	legacySpanExtraAttrs := []attr.Name{}
	for _, label := range cfg.ExtraSpanResourceLabels {
		legacySpanExtraAttrs = append(legacySpanExtraAttrs, attr.Name(label))
	}
	mr.spanExtraAttrs = spanMetricExtraAttrs{
		requests: attribProvider.ForSpanMetrics(legacySpanExtraAttrs, mr.spanMetricsDuration(), mr.spanMetricsCalls()),
		sizes:    attribProvider.ForSpanMetrics(legacySpanExtraAttrs, attributes.SpanMetricsRequestSize, attributes.SpanMetricsResponseSize),
		aliases:  attribProvider.UsesV2Selection(),
	}

	mr.createEventMetrics = mr.createTargetMetricData
	mr.deleteEventMetrics = mr.deleteTargetMetricData

	// initialize attribute getters
	if is.HTTPEnabled() {
		httpGetters := request.SpanOTELGettersForHTTP(unresolved)
		mr.attrHTTPDuration = attributes.OpenTelemetryGetters(
			httpGetters, mr.attributes.For(attributes.HTTPServerDuration))
		mr.attrHTTPClientDuration = attributes.OpenTelemetryGetters(
			httpGetters, mr.attributes.For(attributes.HTTPClientDuration))
		mr.attrHTTPRequestSize = attributes.OpenTelemetryGetters(
			httpGetters, mr.attributes.For(attributes.HTTPServerRequestSize))
		mr.attrHTTPResponseSize = attributes.OpenTelemetryGetters(
			httpGetters, mr.attributes.For(attributes.HTTPServerResponseSize))
		mr.attrHTTPClientRequestSize = attributes.OpenTelemetryGetters(
			httpGetters, mr.attributes.For(attributes.HTTPClientRequestSize))
		mr.attrHTTPClientResponseSize = attributes.OpenTelemetryGetters(
			httpGetters, mr.attributes.For(attributes.HTTPClientResponseSize))
	}

	if is.GRPCEnabled() || is.SunRPCEnabled() {
		mr.attrGRPCServer = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.RPCServerDuration))
		mr.attrGRPCClient = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.RPCClientDuration))
	}

	if is.DBEnabled() {
		// server.port on db.client metrics is reported conditionally per the
		// DB semconv, unless the user explicitly includes it
		explicitPort := mr.attributes.ExplicitlyIncluded(attributes.DBClientDuration, attr.ServerPort)
		mr.attrDBClient = attributes.OpenTelemetryGetters(
			request.SpanOTELGettersForDBClient(unresolved, explicitPort),
			mr.attributes.For(attributes.DBClientDuration))
		mr.attrDBServer = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.DBServerDuration))
	}

	if is.MQEnabled() {
		mr.attrMessagingPublish = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.MessagingPublishDuration))
		mr.attrMessagingProcess = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.MessagingProcessDuration))
	}

	if is.GPUEnabled() {
		mr.attrGPUKernelCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaKernelLaunchCalls))
		mr.attrGPUGraphCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaGraphLaunchCalls))
		mr.attrGPUMemoryAllocations = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaMemoryAllocations))
		mr.attrGPUKernelGridSize = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaKernelGridSize))
		mr.attrGPUKernelBlockSize = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaKernelBlockSize))
		mr.attrGPUMemoryCopies = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaMemoryCopies))
		mr.attrGPUMemoryFreeBytes = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaMemoryFreeBytes))
		mr.attrGPUMemsetBytes = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaMemsetBytes))
		mr.attrGPUStreamCreateCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaStreamCreateCalls))
		mr.attrGPUStreamDestroyCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaStreamDestroyCalls))
		mr.attrGPUEventRecordCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaEventRecordCalls))
		mr.attrGPUEventSynchronizeCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaEventSynchronizeCalls))
		mr.attrGPUStreamSynchronizeCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaStreamSynchronizeCalls))
		mr.attrGPUDeviceSynchronizeCalls = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaDeviceSynchronizeCalls))
		mr.attrGPUHostRegisterBytes = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GPUCudaHostRegisterBytes))
	}

	if is.ISO8583Enabled() {
		mr.attrISO8583RequestDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.ISO8583RequestDuration))
	}
	if is.DNSEnabled() {
		mr.attrDNSLookupDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.DNSLookupDuration))
	}

	if is.GenAIEnabled() {
		mr.attrGenAIInputTokenUsage = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GenAIClientInputTokenUsage))
		mr.attrGenAIOutputTokenUsage = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GenAIClientOutputTokenUsage))
		mr.attrGenAIClientDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.GenAIClientOperationDuration))
		mr.attrMCPClientDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.MCPClientOperationDuration))
		mr.attrMCPServerDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.MCPServerOperationDuration))
		mr.attrMCPClientSessionDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.MCPClientSessionDuration))
		mr.attrMCPServerSessionDuration = attributes.OpenTelemetryGetters(
			mr.attrGetters, mr.attributes.For(attributes.MCPServerSessionDuration))
	}

	mr.reporters, err = otelcfg.NewReporterPool[*svc.Attrs, *Metrics](cfg.ReportersCacheLen, cfg.TTL, timeNow,
		func(id svc.UID, v *Metrics) {
			llog := log.With("service", id)
			llog.Debug("evicting metrics reporter from cache")
			v.closeAllMCPSessions()

			if !mr.pidTracker.ServiceLive(id) {
				mr.deleteTargetMetrics(&id)
			}

			mr.evictions.Go(func() {
				shutdownCtx, cancel := shutdownContext(ctx)
				defer cancel()
				if err := v.provider.Shutdown(shutdownCtx); err != nil {
					llog.Warn("error shutting down evicted metrics provider", "error", err)
				}
				v.cleanupAllMetricsInstances()
			})
		}, mr.newMetricSet)
	if err != nil {
		return nil, fmt.Errorf("creating metrics reporters pool: %w", err)
	}
	// Instantiate the OTLP HTTP or GRPC metrics exporter
	exporter, err := ctxInfo.OTELMetricsExporter.Instantiate(ctx)
	if err != nil {
		return nil, err
	}
	defer releaseExporterOnError(ctx, exporter, &retErr)
	mr.exporter = instrumentMetricsExporter(ctxInfo.Metrics, exporter)

	mr.pidTracker = NewPidServiceTracker()

	if !jointMetricsCfg.DisableTargetInfo {
		if err := mr.setupSystemMetrics(); err != nil {
			return nil, err
		}
	}

	return &mr, nil
}

func (mr *MetricsReporter) otelMetricOptions() []metric.Option {
	var opts []metric.Option
	if !mr.jointMetricsCfg.Features.AppRED() {
		return opts
	}
	if mr.is.HTTPEnabled() {
		opts = append(opts,
			metric.WithView(mr.otelHistogramConfig(attributes.HTTPServerDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.HTTPClientDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
		)

		if mr.jointMetricsCfg.Features.AppSizes() {
			opts = append(opts,
				metric.WithView(mr.otelHistogramConfig(attributes.HTTPServerRequestSize.OTEL, mr.cfg.Buckets.RequestSizeHistogram)),
				metric.WithView(mr.otelHistogramConfig(attributes.HTTPServerResponseSize.OTEL, mr.cfg.Buckets.ResponseSizeHistogram)),
				metric.WithView(mr.otelHistogramConfig(attributes.HTTPClientRequestSize.OTEL, mr.cfg.Buckets.RequestSizeHistogram)),
				metric.WithView(mr.otelHistogramConfig(attributes.HTTPClientResponseSize.OTEL, mr.cfg.Buckets.ResponseSizeHistogram)),
			)
		}
	}

	if mr.is.GRPCEnabled() || mr.is.SunRPCEnabled() || mr.is.HTTPEnabled() {
		opts = append(opts,
			metric.WithView(mr.otelHistogramConfig(attributes.RPCServerDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.RPCClientDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
		)
	}

	if mr.is.ISO8583Enabled() {
		opts = append(opts, metric.WithView(mr.otelHistogramConfig(attributes.ISO8583RequestDuration.OTEL, mr.cfg.Buckets.DurationHistogram)))
	}
	if mr.is.DBEnabled() {
		opts = append(opts,
			metric.WithView(mr.otelHistogramConfig(attributes.DBClientDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.DBServerDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
		)
	}

	if mr.is.MQEnabled() || mr.is.HTTPEnabled() {
		opts = append(opts,
			metric.WithView(mr.otelHistogramConfig(attributes.MessagingPublishDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.MessagingProcessDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
		)
	}

	if mr.is.GenAIEnabled() {
		opts = append(opts,
			metric.WithView(mr.otelHistogramConfig(attributes.GenAIClientOperationDuration.OTEL, mr.cfg.Buckets.GenAIClientDurationHistogram)),
			// the input tokens and output tokens are the same metric, we just need to distinguish the attributes, so we can write the token type
			metric.WithView(mr.otelHistogramConfig(attributes.GenAIClientInputTokenUsage.OTEL, mr.cfg.Buckets.GenAITokenUsageHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.MCPClientOperationDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.MCPServerOperationDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.MCPClientSessionDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
			metric.WithView(mr.otelHistogramConfig(attributes.MCPServerSessionDuration.OTEL, mr.cfg.Buckets.DurationHistogram)),
		)
	}

	return opts
}

// rpcClientRecorded and msgPublishRecorded mirror the enablement conditions the
// corresponding instruments are created under. An HTTP client subtype routed to
// another domain's instrument must check the owning domain, not its own: with
// none of these features enabled the instrument is nil.
func (mr *MetricsReporter) rpcClientRecorded() bool {
	return mr.is.GRPCEnabled() || mr.is.SunRPCEnabled() || mr.is.HTTPEnabled()
}

func (mr *MetricsReporter) msgPublishRecorded() bool {
	return mr.is.MQEnabled() || mr.is.HTTPEnabled()
}

func (mr *MetricsReporter) usesLegacySpanNames() bool {
	return mr.jointMetricsCfg.Features.LegacySpanMetrics()
}

// spanMetricsDuration is the declaration selected by the configured feature. Callers must take
// the name and the unit from it together: the legacy declaration's absent unit is what keeps its
// derived Prometheus name free of a _seconds suffix.
func (mr *MetricsReporter) spanMetricsDuration() attributes.Name {
	if mr.usesLegacySpanNames() {
		return attributes.SpanMetricsLatencyLegacy
	}

	return attributes.SpanMetricsDurationOTel
}

func (mr *MetricsReporter) spanMetricsLatencyName() string {
	return mr.spanMetricsDuration().OTEL
}

func (mr *MetricsReporter) spanMetricOptions() []metric.Option {
	if !mr.jointMetricsCfg.Features.SpanMetrics() {
		return []metric.Option{}
	}
	return []metric.Option{
		metric.WithView(mr.otelHistogramConfig(mr.spanMetricsLatencyName(), mr.cfg.Buckets.DurationHistogram)),
	}
}

func (mr *MetricsReporter) setupSystemMetrics() error {
	systemMetrics := mr.newMetricsInstance(nil)
	mr.systemProvider = systemMetrics.provider
	systemMeter := systemMetrics.provider.Meter(reporterName, obiMeterOptions()...)

	if err := mr.setupTargetInfo(systemMeter); err != nil {
		return fmt.Errorf("setting up target info: %w", err)
	}

	if err := mr.setupTracesTargetInfo(systemMeter); err != nil {
		return fmt.Errorf("setting up traces target info: %w", err)
	}

	return nil
}

func (mr *MetricsReporter) setupTargetInfo(meter instrument.Meter) error {
	var err error
	mr.targetInfo, err = meter.Int64UpDownCounter(TargetInfo, instrument.WithDescription("Target metadata"))
	if err != nil {
		return fmt.Errorf("creating target info: %w", err)
	}

	return nil
}

func (mr *MetricsReporter) setupHTTPSizeMeters(m *Metrics, meter instrument.Meter) error {
	httpRequestSize, err := meter.Float64Histogram(attributes.HTTPServerRequestSize.OTEL, instrument.WithUnit(attributes.HTTPServerRequestSize.Unit))
	if err != nil {
		return fmt.Errorf("creating http request size histogram metric: %w", err)
	}
	m.httpRequestSize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
		m.ctx, httpRequestSize, mr.attrHTTPRequestSize, timeNow, mr.cfg.TTL)

	httpResponseSize, err := meter.Float64Histogram(attributes.HTTPServerResponseSize.OTEL, instrument.WithUnit(attributes.HTTPServerResponseSize.Unit))
	if err != nil {
		return fmt.Errorf("creating http response size histogram metric: %w", err)
	}
	m.httpResponseSize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
		m.ctx, httpResponseSize, mr.attrHTTPResponseSize, timeNow, mr.cfg.TTL)

	httpClientRequestSize, err := meter.Float64Histogram(attributes.HTTPClientRequestSize.OTEL, instrument.WithUnit(attributes.HTTPClientRequestSize.Unit))
	if err != nil {
		return fmt.Errorf("creating http client request size histogram metric: %w", err)
	}
	m.httpClientRequestSize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
		m.ctx, httpClientRequestSize, mr.attrHTTPClientRequestSize, timeNow, mr.cfg.TTL)

	httpClientResponseSize, err := meter.Float64Histogram(attributes.HTTPClientResponseSize.OTEL, instrument.WithUnit(attributes.HTTPClientResponseSize.Unit))
	if err != nil {
		return fmt.Errorf("creating http client response size histogram metric: %w", err)
	}
	m.httpClientResponseSize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
		m.ctx, httpClientResponseSize, mr.attrHTTPClientResponseSize, timeNow, mr.cfg.TTL)

	return nil
}

// nolint: cyclop
func (mr *MetricsReporter) setupOtelMeters(m *Metrics, meter instrument.Meter) error {
	if !mr.jointMetricsCfg.Features.AppRED() {
		return nil
	}

	if mr.is.HTTPEnabled() {
		httpDuration, err := meter.Float64Histogram(attributes.HTTPServerDuration.OTEL, instrument.WithUnit(attributes.HTTPServerDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating http duration histogram metric: %w", err)
		}
		m.httpDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, httpDuration, mr.attrHTTPDuration, timeNow, mr.cfg.TTL)

		httpClientDuration, err := meter.Float64Histogram(attributes.HTTPClientDuration.OTEL, instrument.WithUnit(attributes.HTTPClientDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating http duration histogram metric: %w", err)
		}
		m.httpClientDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, httpClientDuration, mr.attrHTTPClientDuration, timeNow, mr.cfg.TTL)

		if mr.jointMetricsCfg.Features.AppSizes() {
			if err := mr.setupHTTPSizeMeters(m, meter); err != nil {
				return err
			}
		}
	}

	if mr.is.GRPCEnabled() || mr.is.SunRPCEnabled() || mr.is.HTTPEnabled() {
		grpcDuration, err := meter.Float64Histogram(attributes.RPCServerDuration.OTEL, instrument.WithUnit(attributes.RPCServerDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating grpc duration histogram metric: %w", err)
		}
		m.grpcDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, grpcDuration, mr.attrGRPCServer, timeNow, mr.cfg.TTL)

		grpcClientDuration, err := meter.Float64Histogram(attributes.RPCClientDuration.OTEL, instrument.WithUnit(attributes.RPCClientDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating grpc duration histogram metric: %w", err)
		}
		m.grpcClientDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, grpcClientDuration, mr.attrGRPCClient, timeNow, mr.cfg.TTL)
	}

	if mr.is.DBEnabled() {
		dbClientDuration, err := meter.Float64Histogram(attributes.DBClientDuration.OTEL, instrument.WithUnit(attributes.DBClientDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating db client duration histogram metric: %w", err)
		}
		m.dbClientDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, dbClientDuration, mr.attrDBClient, timeNow, mr.cfg.TTL)

		dbServerDuration, err := meter.Float64Histogram(attributes.DBServerDuration.OTEL, instrument.WithUnit(attributes.DBServerDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating db server duration histogram metric: %w", err)
		}
		m.dbServerDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, dbServerDuration, mr.attrDBServer, timeNow, mr.cfg.TTL)
	}

	if mr.is.MQEnabled() || mr.is.HTTPEnabled() {
		msgPublishDuration, err := meter.Float64Histogram(attributes.MessagingPublishDuration.OTEL, instrument.WithUnit(attributes.MessagingPublishDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating messaging client publish duration histogram metric: %w", err)
		}
		m.msgPublishDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, msgPublishDuration, mr.attrMessagingPublish, timeNow, mr.cfg.TTL)

		msgProcessDuration, err := meter.Float64Histogram(attributes.MessagingProcessDuration.OTEL, instrument.WithUnit(attributes.MessagingProcessDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating messaging client process duration histogram metric: %w", err)
		}
		m.msgProcessDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, msgProcessDuration, mr.attrMessagingProcess, timeNow, mr.cfg.TTL)
	}

	if mr.is.GPUEnabled() {
		gpuKernelCallsTotal, err := meter.Int64Counter(attributes.GPUCudaKernelLaunchCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu kernel calls total: %w", err)
		}
		m.gpuKernelCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuKernelCallsTotal, mr.attrGPUKernelCalls, timeNow, mr.cfg.TTL)

		gpuGraphCallsTotal, err := meter.Int64Counter(attributes.GPUCudaGraphLaunchCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu graph calls total: %w", err)
		}
		m.gpuGraphCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuGraphCallsTotal, mr.attrGPUGraphCalls, timeNow, mr.cfg.TTL)

		gpuMemoryAllocationsTotal, err := meter.Int64Counter(attributes.GPUCudaMemoryAllocations.OTEL, instrument.WithUnit(attributes.GPUCudaMemoryAllocations.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu memory allocations total: %w", err)
		}
		m.gpuMemoryAllocsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuMemoryAllocationsTotal, mr.attrGPUMemoryAllocations, timeNow, mr.cfg.TTL)

		gpuMemoryFreeBytesTotal, err := meter.Int64Counter(attributes.GPUCudaMemoryFreeBytes.OTEL, instrument.WithUnit(attributes.GPUCudaMemoryFreeBytes.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu memory free bytes total: %w", err)
		}
		m.gpuMemoryFreeBytesTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuMemoryFreeBytesTotal, mr.attrGPUMemoryFreeBytes, timeNow, mr.cfg.TTL)

		gpuMemsetBytesTotal, err := meter.Int64Counter(attributes.GPUCudaMemsetBytes.OTEL, instrument.WithUnit(attributes.GPUCudaMemsetBytes.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu memset bytes total: %w", err)
		}
		m.gpuMemsetBytesTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuMemsetBytesTotal, mr.attrGPUMemsetBytes, timeNow, mr.cfg.TTL)

		gpuStreamCreateCallsTotal, err := meter.Int64Counter(attributes.GPUCudaStreamCreateCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu stream create calls total: %w", err)
		}
		m.gpuStreamCreateCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuStreamCreateCallsTotal, mr.attrGPUStreamCreateCalls, timeNow, mr.cfg.TTL)

		gpuStreamDestroyCallsTotal, err := meter.Int64Counter(attributes.GPUCudaStreamDestroyCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu stream destroy calls total: %w", err)
		}
		m.gpuStreamDestroyCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuStreamDestroyCallsTotal, mr.attrGPUStreamDestroyCalls, timeNow, mr.cfg.TTL)

		gpuEventRecordCallsTotal, err := meter.Int64Counter(attributes.GPUCudaEventRecordCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu event record calls total: %w", err)
		}
		m.gpuEventRecordCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuEventRecordCallsTotal, mr.attrGPUEventRecordCalls, timeNow, mr.cfg.TTL)

		gpuEventSynchronizeCallsTotal, err := meter.Int64Counter(attributes.GPUCudaEventSynchronizeCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu event synchronize calls total: %w", err)
		}
		m.gpuEventSynchronizeCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuEventSynchronizeCallsTotal, mr.attrGPUEventSynchronizeCalls, timeNow, mr.cfg.TTL)

		gpuStreamSynchronizeCallsTotal, err := meter.Int64Counter(attributes.GPUCudaStreamSynchronizeCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu stream synchronize calls total: %w", err)
		}
		m.gpuStreamSynchronizeCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuStreamSynchronizeCallsTotal, mr.attrGPUStreamSynchronizeCalls, timeNow, mr.cfg.TTL)

		gpuDeviceSynchronizeCallsTotal, err := meter.Int64Counter(attributes.GPUCudaDeviceSynchronizeCalls.OTEL)
		if err != nil {
			return fmt.Errorf("creating gpu device synchronize calls total: %w", err)
		}
		m.gpuDeviceSynchronizeCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuDeviceSynchronizeCallsTotal, mr.attrGPUDeviceSynchronizeCalls, timeNow, mr.cfg.TTL)

		gpuHostRegisterBytesTotal, err := meter.Int64Counter(attributes.GPUCudaHostRegisterBytes.OTEL, instrument.WithUnit(attributes.GPUCudaHostRegisterBytes.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu host register bytes total: %w", err)
		}
		m.gpuHostRegisterBytesTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
			m.ctx, gpuHostRegisterBytesTotal, mr.attrGPUHostRegisterBytes, timeNow, mr.cfg.TTL)

		gpuKernelGridSize, err := meter.Float64Histogram(attributes.GPUCudaKernelGridSize.OTEL, instrument.WithUnit(attributes.GPUCudaKernelGridSize.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu kernel grid size histogram: %w", err)
		}
		m.gpuKernelGridSize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, gpuKernelGridSize, mr.attrGPUKernelGridSize, timeNow, mr.cfg.TTL)

		gpuKernelBlockSize, err := meter.Float64Histogram(attributes.GPUCudaKernelBlockSize.OTEL, instrument.WithUnit(attributes.GPUCudaKernelBlockSize.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu kernel block size histogram: %w", err)
		}
		m.gpuKernelBlockSize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, gpuKernelBlockSize, mr.attrGPUKernelBlockSize, timeNow, mr.cfg.TTL)

		gpuMemoryCopySize, err := meter.Float64Histogram(attributes.GPUCudaMemoryCopies.OTEL, instrument.WithUnit(attributes.GPUCudaMemoryCopies.Unit))
		if err != nil {
			return fmt.Errorf("creating gpu memcpy size histogram: %w", err)
		}
		m.gpuMemoryCopySize = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, gpuMemoryCopySize, mr.attrGPUMemoryCopies, timeNow, mr.cfg.TTL)
	}

	if mr.is.ISO8583Enabled() {
		histogram, err := meter.Float64Histogram(attributes.ISO8583RequestDuration.OTEL, instrument.WithUnit(attributes.ISO8583RequestDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating ISO 8583 request duration histogram: %w", err)
		}
		m.iso8583RequestDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, histogram, mr.attrISO8583RequestDuration, timeNow, mr.cfg.TTL)
	}
	if mr.is.DNSEnabled() {
		dnsLookupDuration, err := meter.Float64Histogram(attributes.DNSLookupDuration.OTEL, instrument.WithUnit(attributes.DNSLookupDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating dns lookup duration histogram: %w", err)
		}
		m.dnsLookupDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, dnsLookupDuration, mr.attrDNSLookupDuration, timeNow, mr.cfg.TTL)
	}

	if mr.is.GenAIEnabled() {
		genAIClientDuration, err := meter.Float64Histogram(attributes.GenAIClientOperationDuration.OTEL, instrument.WithUnit(attributes.GenAIClientOperationDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating genai client operation duration histogram: %w", err)
		}
		m.genAIClientDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, genAIClientDuration, mr.attrGenAIClientDuration, timeNow, mr.cfg.TTL)

		// the input tokens and output tokens are the same metric, we just need to distinguish the attributes, so we can write the token type
		genAITokenUsage, err := meter.Float64Histogram(attributes.GenAIClientInputTokenUsage.OTEL, instrument.WithUnit(attributes.GenAIClientInputTokenUsage.Unit))
		if err != nil {
			return fmt.Errorf("creating genai client token usage histogram: %w", err)
		}
		// the attributes have the same keys, we just need custom attribute getter for input vs. output token type
		m.genAIInputTokenUsage = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, genAITokenUsage, mr.attrGenAIInputTokenUsage, timeNow, mr.cfg.TTL)
		m.genAIOutputTokenUsage = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, genAITokenUsage, mr.attrGenAIOutputTokenUsage, timeNow, mr.cfg.TTL)

		mcpClientOperationDuration, err := meter.Float64Histogram(attributes.MCPClientOperationDuration.OTEL, instrument.WithUnit(attributes.MCPClientOperationDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating mcp client operation duration histogram: %w", err)
		}
		m.mcpClientOperationDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, mcpClientOperationDuration, mr.attrMCPClientDuration, timeNow, mr.cfg.TTL)

		mcpServerOperationDuration, err := meter.Float64Histogram(attributes.MCPServerOperationDuration.OTEL, instrument.WithUnit(attributes.MCPServerOperationDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating mcp server operation duration histogram: %w", err)
		}
		m.mcpServerOperationDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, mcpServerOperationDuration, mr.attrMCPServerDuration, timeNow, mr.cfg.TTL)

		mcpClientSessionDuration, err := meter.Float64Histogram(attributes.MCPClientSessionDuration.OTEL, instrument.WithUnit(attributes.MCPClientSessionDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating mcp client session duration histogram: %w", err)
		}
		m.mcpClientSessionDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, mcpClientSessionDuration, mr.attrMCPClientSessionDuration, timeNow, mr.cfg.TTL)

		mcpServerSessionDuration, err := meter.Float64Histogram(attributes.MCPServerSessionDuration.OTEL, instrument.WithUnit(attributes.MCPServerSessionDuration.Unit))
		if err != nil {
			return fmt.Errorf("creating mcp server session duration histogram: %w", err)
		}
		m.mcpServerSessionDuration = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
			m.ctx, mcpServerSessionDuration, mr.attrMCPServerSessionDuration, timeNow, mr.cfg.TTL)
	}

	return nil
}

func (mr *MetricsReporter) spanMetricsCalls() attributes.Name {
	if mr.usesLegacySpanNames() {
		return attributes.SpanMetricsCallsLegacy
	}

	return attributes.SpanMetricsCallsOTel
}

func (mr *MetricsReporter) spanMetricsCallsName() string {
	return mr.spanMetricsCalls().OTEL
}

func (mr *MetricsReporter) setupSpanSizeMeters(m *Metrics, meter instrument.Meter) error {
	if !mr.jointMetricsCfg.Features.SpanSizes() {
		return nil
	}

	var err error

	spanMetricAttrs := mr.spanMetricAttributes()

	spanMetricsRequestSizeTotal, err := meter.Float64Counter(SpanMetricsRequestSizes)
	if err != nil {
		return fmt.Errorf("creating span metric request size total: %w", err)
	}
	m.spanMetricsRequestSizeTotal = NewExpirer[*request.Span, instrument.Float64Counter, float64](
		m.ctx, spanMetricsRequestSizeTotal, spanMetricAttrs, timeNow, mr.cfg.TTL)

	spanMetricsResponseSizeTotal, err := meter.Float64Counter(SpanMetricsResponseSizes)
	if err != nil {
		return fmt.Errorf("creating span metric response size total: %w", err)
	}
	m.spanMetricsResponseSizeTotal = NewExpirer[*request.Span, instrument.Float64Counter, float64](
		m.ctx, spanMetricsResponseSizeTotal, spanMetricAttrs, timeNow, mr.cfg.TTL)

	return nil
}

func (mr *MetricsReporter) setupTracesTargetInfo(meter instrument.Meter) error {
	var err error

	mr.tracesTargetInfo, err = meter.Int64UpDownCounter(TracesTargetInfo)
	if err != nil {
		return fmt.Errorf("creating span metric traces target info: %w", err)
	}

	return nil
}

func (mr *MetricsReporter) setupSpanMeters(m *Metrics, meter instrument.Meter) error {
	if !mr.jointMetricsCfg.Features.SpanMetrics() {
		return nil
	}

	var err error

	spanMetricAttrs := mr.spanMetricAttributes()

	duration := mr.spanMetricsDuration()

	spanMetricsLatency, err := meter.Float64Histogram(duration.OTEL, instrument.WithUnit(duration.Unit))
	if err != nil {
		return fmt.Errorf("creating span metric histogram for latency: %w", err)
	}
	m.spanMetricsLatency = NewExpirer[*request.Span, instrument.Float64Histogram, float64](
		m.ctx, spanMetricsLatency, spanMetricAttrs, timeNow, mr.cfg.TTL)

	spanMetricsCallsTotal, err := meter.Int64Counter(mr.spanMetricsCallsName())
	if err != nil {
		return fmt.Errorf("creating span metric calls total: %w", err)
	}
	m.spanMetricsCallsTotal = NewExpirer[*request.Span, instrument.Int64Counter, int64](
		m.ctx, spanMetricsCallsTotal, spanMetricAttrs, timeNow, mr.cfg.TTL)

	return nil
}

func (mr *MetricsReporter) newMetricsInstance(service *svc.Attrs) Metrics {
	mlog := mlog()
	var resourceAttributes []attribute.KeyValue
	if service != nil {
		mlog = mlog.With("service", service)
		resourceAttributes = append(otelcfg.GetAppResourceAttrs(&mr.nodeMeta, service), otelcfg.ResourceAttrsFromEnv(service)...)
		resourceAttributes = otelcfg.FilterResourceAttrs(resourceAttributes, mr.userAttribSelection)
	}
	mlog.Debug("creating new Metrics reporter")
	resources := resource.NewWithAttributes(attr.OBISchemaURL, resourceAttributes...)

	opts := []metric.Option{
		metric.WithResource(resources),
		metric.WithReader(metric.NewPeriodicReader(sharedExporter{mr.exporter},
			metric.WithInterval(mr.cfg.Interval))),
		metric.WithExemplarFilter(mr.cfg.GetExemplarFilter()),
	}

	opts = append(opts, mr.otelMetricOptions()...)
	opts = append(opts, mr.spanMetricOptions()...)

	mctx, cancel := context.WithCancel(mr.ctx)

	return Metrics{
		ctx:         mctx,
		cancel:      cancel,
		service:     service,
		mcpSessions: mcpsession.NewStore(),
		provider: metric.NewMeterProvider(
			opts...,
		),
	}
}

func (mr *MetricsReporter) newMetricSet(service *svc.Attrs) (*Metrics, error) {
	m := mr.newMetricsInstance(service)

	mlog().Debug("creating new metric set", "service", service)
	// time units for HTTP and GRPC durations are in seconds, according to the OTEL specification:
	// https://opentelemetry.io/docs/specs/semconv/http/http-metrics/#metric-httpserverrequestduration
	meter := m.provider.Meter(reporterName, obiMeterOptions()...)
	var err error

	err = mr.setupMetricExpirers(&m, meter)
	if err != nil {
		return nil, err
	}

	// Sessions are expired in the background: idle ones must be closed and
	// their duration histogram recorded even when no further MCP traffic
	// arrives for the service.
	go m.mcpSessions.Start(m.ctx, mr.cfg.TTL, m.closeMCPSession)

	return &m, nil
}

func (mr *MetricsReporter) setupMetricExpirers(m *Metrics, meter instrument.Meter) error {
	if err := mr.setupOtelMeters(m, meter); err != nil {
		return err
	}

	if err := mr.setupSpanMeters(m, meter); err != nil {
		return err
	}

	if err := mr.setupSpanSizeMeters(m, meter); err != nil {
		return err
	}

	return nil
}

func (mr *MetricsReporter) isExponentialAggregation() bool {
	switch mr.cfg.HistogramAggregation {
	case otelcfg.HistogramAggregationExponential:
		return true
	case otelcfg.HistogramAggregationExplicit:
	// do nothing
	default:
		mr.log.Warn("invalid value for histogram aggregation. Accepted values are: "+
			string(otelcfg.HistogramAggregationExponential)+", "+string(otelcfg.HistogramAggregationExplicit)+" (default). Using default",
			"value", mr.cfg.HistogramAggregation)
		mr.cfg.HistogramAggregation = otelcfg.HistogramAggregationExplicit
	}
	return false
}

// shutdownTimeout bounds the final collection/export. It matches the default
// export timeout the SDK PeriodicReader applies when the caller sets no deadline.
const shutdownTimeout = 30 * time.Second

// shutdownContext returns a context for a reporter's final collection/export.
// On the normal shutdown path ctx.Done() is what exits the reporter, so its context is
// already canceled and would abort the flush; the returned context is detached from
// it and bounded by the remaining shutdown budget instead.
func shutdownContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return shutdown.Bounded(ctx, shutdownTimeout)
}

func waitWithin(ctx context.Context, wg *sync.WaitGroup) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (mr *MetricsReporter) close() {
	// Drain every per-service metric set before shutting down the shared exporter.
	// provider.Shutdown performs a final collection/export, so sessions and other
	// pending observations are flushed even when the process stops before TTL eviction.
	shutdownCtx, cancel := shutdownContext(mr.ctx)
	defer cancel()
	mr.reporters.ForEach(func(id svc.UID, m *Metrics) {
		llog := mlog().With("service", id)
		llog.Debug("shutting down metrics reporter")
		m.closeAllMCPSessions()
		if err := m.provider.Shutdown(shutdownCtx); err != nil {
			llog.Warn("error shutting down metrics provider", "error", err)
		}
		m.cleanupAllMetricsInstances()
	})
	if mr.systemProvider != nil {
		if err := mr.systemProvider.Shutdown(shutdownCtx); err != nil {
			mlog().Warn("error shutting down system metrics provider", "error", err)
		}
	}
	waitWithin(shutdownCtx, &mr.evictions)

	go func() {
		// The context above is canceled when close returns, so bound this one separately.
		exportCtx, cancel := shutdownContext(mr.ctx)
		defer cancel()
		if err := mr.exporter.Shutdown(exportCtx); err != nil {
			mlog().Warn("closing metrics provider", "error", err)
			return
		}
		mlog().Debug("Metrics reporter closed")
	}()
}

func obiMeterOptions() []instrument.MeterOption {
	return []instrument.MeterOption{
		instrument.WithInstrumentationVersion(attr.TelemetryDistroVersion()),
		instrument.WithSchemaURL(attr.OBISchemaURL),
	}
}

// sharedExporter wraps an sdkmetric.Exporter so that Shutdown is a no-op.
// Per-service MeterProviders own a PeriodicReader that cascades Shutdown into
// the exporter; without this wrapper, evicting one service would shut down the
// exporter shared by every other service. The owning MetricsReporter calls
// Shutdown on the underlying exporter directly from its own close().
type sharedExporter struct{ sdkmetric.Exporter }

func (sharedExporter) Shutdown(_ context.Context) error { return nil }

func releaseExporterOnError(ctx context.Context, exporter sdkmetric.Exporter, err *error) {
	if *err != nil {
		_ = exporter.Shutdown(ctx)
	}
}

// instrumentMetricsExporter checks whether the context is configured to report internal metrics and,
// in this case, wraps the passed metrics exporter inside an instrumented exporter
func instrumentMetricsExporter(internalMetrics imetrics.Reporter, in sdkmetric.Exporter) sdkmetric.Exporter {
	// avoid wrapping the instrumented exporter if we don't have
	// internal instrumentation (NoopReporter)
	if internalMetrics == nil || imetrics.IsBuiltinNoopReporter(internalMetrics) {
		return in
	}
	return &instrumentedMetricsExporter{
		Exporter: in,
		internal: internalMetrics,
	}
}

func (mr *MetricsReporter) otelHistogramConfig(
	metricName string,
	buckets []float64,
) metric.View {
	return newHistogramView(metricName, reporterName, buckets, mr.isExponentialAggregation(), mr.cfg.ExponentialHistogram)
}

func newHistogramView(metricName, scopeName string, buckets []float64, isExponential bool, expCfg otelcfg.ExponentialHistogramConfig) metric.View {
	if isExponential {
		return metric.NewView(
			metric.Instrument{
				Name:  metricName,
				Scope: instrumentation.Scope{Name: scopeName},
			},
			metric.Stream{
				Name: metricName,
				Aggregation: sdkmetric.AggregationBase2ExponentialHistogram{
					MaxScale: expCfg.MaxScale,
					MaxSize:  expCfg.MaxSize,
				},
			})
	}
	return metric.NewView(
		metric.Instrument{
			Name:  metricName,
			Scope: instrumentation.Scope{Name: scopeName},
		},
		metric.Stream{
			Name: metricName,
			Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
				Boundaries: buckets,
			},
		})
}

func (mr *MetricsReporter) tracesResourceAttributes(service *svc.Attrs) attribute.Set {
	if service == nil {
		return *attribute.EmptySet()
	}
	baseAttrs := []attribute.KeyValue{
		semconv.ServiceName(service.UID.Name),
		semconv.ServiceInstanceID(service.UID.Instance),
		semconv.ServiceNamespace(service.UID.Namespace),
		semconv.TelemetrySDKLanguageKey.String(service.SDKLanguage.String()),
		semconv.TelemetrySDKNameKey.String(attr.VendorSDKName),
		semconv.TelemetrySDKVersion(attr.VendorSDKVersion),
		semconv.TelemetryDistroName(attr.TelemetryDistroName),
		semconv.TelemetryDistroVersion(attr.TelemetryDistroVersion()),
		request.SourceMetric(attr.VendorPrefix),
		semconv.OSTypeKey.String("linux"),
	}

	extraAttrs := make([]attribute.KeyValue, 0, len(service.Metadata)+len(mr.nodeMeta.Metadata)+1)
	extraAttrs = append(extraAttrs, semconv.HostID(mr.nodeMeta.HostID))
	for k, v := range service.Metadata {
		extraAttrs = append(extraAttrs, k.OTEL().String(v))
	}

	for _, entry := range mr.nodeMeta.Metadata {
		if _, decorated := service.Metadata[entry.Key]; entry.Key == attr.K8sClusterName && decorated {
			continue
		}
		extraAttrs = append(extraAttrs, entry.Key.OTEL().String(entry.Value))
	}

	filteredAttrs := otelcfg.GetFilteredAttributesByPrefix(baseAttrs, mr.userAttribSelection, extraAttrs, MetricTypes)
	filteredAttrs = otelcfg.FilterResourceAttrs(filteredAttrs, mr.userAttribSelection)
	return attribute.NewSet(filteredAttrs...)
}

// spanMetricAttributes follow a given specification, so their attribute getters are predefined and can't be
// selected by the user.
//
// The host id is absent by design: it lives on the resource (otelcfg.resourceAttrs), which both
// exporters render as target_info{host_id}.
func (mr *MetricsReporter) spanMetricAttributes() []attributes.Field[*request.Span, attribute.KeyValue] {
	return attributes.OpenTelemetryGetters(
		mr.attrGetters, []attr.Name{
			attr.ServiceName,
			attr.ServiceInstanceID,
			attr.ServiceNamespace,
			attr.SpanKind,
			attr.SpanName,
			attr.StatusCode,
			attr.Source,
			attr.TelemetrySDKLanguage,
		})
}

type spanMetricExtraAttrs struct {
	requests []attr.Name
	sizes    []attr.Name
	aliases  bool
}

func spanMetadataAttrs(span *request.Span, names []attr.Name, aliases bool) []attribute.KeyValue {
	var kvs []attribute.KeyValue
	for _, name := range names {
		if key, v, ok := attributes.SpanMetadataValue(span.Service.Metadata, name, aliases); ok {
			kvs = append(kvs, key.OTEL().String(v))
		}
	}
	return kvs
}

func otelMetricsAccepted(span *request.Span) bool {
	return span.Service.Features.AppRED() && !span.Service.ExportsOTelMetrics()
}

func otelSpanMetricsAccepted(span *request.Span) bool {
	return span.Service.Features.AnySpanMetrics() &&
		!span.Service.ExportsOTelMetricsSpan() && !span.IsDNSSpan()
}

//nolint:cyclop
func (r *Metrics) record(span *request.Span, mr *MetricsReporter) {
	t := span.Timings()
	duration := t.End.Sub(t.RequestStart).Seconds()

	ctx := trace.ContextWithSpanContext(r.ctx, trace.SpanContext{}.WithTraceID(span.TraceID).WithSpanID(span.SpanID).WithTraceFlags(trace.TraceFlags(span.TraceFlags)))

	// A record finished without its response ends when something other than the response
	// ended it, so its duration and response size describe more than the request they
	// name. Only HTTP marks a span this way; every instrument below still gets the
	// duration and body sizes it always did for every other event type.
	measured := !request.IgnoreDurations(span)

	// Data point timestamps are the collection time, not the span end time: the OTel
	// metrics API takes no per-measurement timestamp. Span-accurate timing lives in
	// traces and in the exemplars attached through ctx.
	if otelMetricsAccepted(span) {
		switch span.Type {
		case request.EventTypeHTTP:
			// JSON-RPC over HTTP gets recorded as RPC server metrics
			if span.SubType == request.HTTPSubtypeJSONRPC && mr.is.GRPCEnabled() {
				if measured {
					grpcDuration, attrs := r.grpcDuration.ForRecord(span)
					grpcDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			} else if span.SubType == request.HTTPSubtypeMCP && mr.is.GenAIEnabled() {
				if measured {
					mcpServerOperationDuration, attrs := r.mcpServerOperationDuration.ForRecord(span)
					mcpServerOperationDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
				r.recordMCPSession(span, t)
			} else if mr.is.HTTPEnabled() {
				if measured {
					httpDuration, attrs := r.httpDuration.ForRecord(span)
					httpDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}

				if span.Service.Features.AppSizes() {
					httpRequestSize, attrs := r.httpRequestSize.ForRecord(span)
					httpRequestSize.Record(ctx, float64(span.RequestBodyLength()), instrument.WithAttributeSet(attrs))

					// The response size is not known: a record finished without its
					// response carries a zeroed length, and publishing that would
					// report an empty response for a call whose response was never
					// seen.
					if measured {
						httpResponseSize, attrs := r.httpResponseSize.ForRecord(span)
						httpResponseSize.Record(ctx, float64(span.ResponseBodyLength()), instrument.WithAttributeSet(attrs))
					}
				}
			}
		case request.EventTypeGRPC:
			if mr.is.GRPCEnabled() {
				grpcDuration, attrs := r.grpcDuration.ForRecord(span)
				grpcDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGRPCClient:
			if mr.is.GRPCEnabled() {
				grpcClientDuration, attrs := r.grpcClientDuration.ForRecord(span)
				grpcClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeSunRPCClient:
			if mr.is.SunRPCEnabled() {
				grpcClientDuration, attrs := r.grpcClientDuration.ForRecord(span)
				grpcClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeSunRPCServer:
			if mr.is.SunRPCEnabled() {
				grpcDuration, attrs := r.grpcDuration.ForRecord(span)
				grpcDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeHTTPClient:
			// HTTP client subtypes that are database calls get recorded as db client metrics
			if mr.is.DBEnabled() && (span.SubType == request.HTTPSubtypeSQLPP || span.SubType == request.HTTPSubtypeElasticsearch) {
				if measured {
					dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
					dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			} else if span.SubType == request.HTTPSubtypeJSONRPC && mr.is.GRPCEnabled() {
				if measured {
					grpcClientDuration, attrs := r.grpcClientDuration.ForRecord(span)
					grpcClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			} else if span.SubType == request.HTTPSubtypeAWSS3 && mr.rpcClientRecorded() {
				if measured {
					grpcClientDuration, attrs := r.grpcClientDuration.ForRecord(span)
					grpcClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			} else if request.IsAWSMessagingClientOperation(span) && mr.msgPublishRecorded() {
				if measured {
					msgPublishDuration, attrs := r.msgPublishDuration.ForRecord(span)
					msgPublishDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			} else if span.SubType == request.HTTPSubtypeMCP && mr.is.GenAIEnabled() {
				if measured {
					mcpClientOperationDuration, attrs := r.mcpClientOperationDuration.ForRecord(span)
					mcpClientOperationDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
				r.recordMCPSession(span, t)
			} else if mr.is.GenAIEnabled() && request.IsGenAISubtype(span.SubType) {
				if measured {
					genAIClientDuration, attrs := r.genAIClientDuration.ForRecord(span)
					genAIClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
					if tokens, reported := span.GenAIInputTokenCount(); reported {
						genAIInputTokenUsage, attrs := r.genAIInputTokenUsage.ForRecord(span)
						genAIInputTokenUsage.Record(ctx, float64(tokens), instrument.WithAttributeSet(attrs))
					}
					if tokens, reported := span.GenAIOutputTokenCount(); reported {
						genAIOutputTokenUsage, attrs := r.genAIOutputTokenUsage.ForRecord(span)
						genAIOutputTokenUsage.Record(ctx, float64(tokens), instrument.WithAttributeSet(attrs))
					}
				}
			} else if mr.is.HTTPEnabled() {
				if measured {
					httpClientDuration, attrs := r.httpClientDuration.ForRecord(span)
					httpClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}

				if span.Service.Features.AppSizes() {
					httpClientRequestSize, attrs := r.httpClientRequestSize.ForRecord(span)
					httpClientRequestSize.Record(ctx, float64(span.RequestBodyLength()), instrument.WithAttributeSet(attrs))

					if measured {
						httpClientResponseSize, attrs := r.httpClientResponseSize.ForRecord(span)
						httpClientResponseSize.Record(ctx, float64(span.ResponseBodyLength()), instrument.WithAttributeSet(attrs))
					}
				}
			}
		case request.EventTypeRedisClient:
			if mr.is.RedisEnabled() {
				dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
				dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeRedisServer:
			if mr.is.RedisEnabled() {
				dbServerDuration, attrs := r.dbServerDuration.ForRecord(span)
				dbServerDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeSQLClient:
			if mr.is.SQLEnabled() {
				dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
				dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeSQLServer:
			if mr.is.SQLEnabled() {
				dbServerDuration, attrs := r.dbServerDuration.ForRecord(span)
				dbServerDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeMongoClient:
			if mr.is.MongoEnabled() {
				dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
				dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeCouchbaseClient:
			if mr.is.CouchbaseEnabled() {
				dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
				dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeMemcachedClient:
			if mr.is.MemcachedEnabled() {
				dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
				dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeMemcachedServer:
			if mr.is.MemcachedEnabled() {
				dbServerDuration, attrs := r.dbServerDuration.ForRecord(span)
				dbServerDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeAerospikeClient:
			if mr.is.AerospikeEnabled() {
				dbClientDuration, attrs := r.dbClientDuration.ForRecord(span)
				dbClientDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeKafkaClient, request.EventTypeKafkaServer:
			if mr.is.KafkaEnabled() {
				switch request.MessagingOperationTypeOf(span.Method) {
				case request.MessagingSend:
					msgPublishDuration, attrs := r.msgPublishDuration.ForRecord(span)
					msgPublishDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				case request.MessagingProcess:
					msgProcessDuration, attrs := r.msgProcessDuration.ForRecord(span)
					msgProcessDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			}
		case request.EventTypeMQTTClient, request.EventTypeMQTTServer:
			if mr.is.MQTTEnabled() {
				switch request.MessagingOperationTypeOf(span.Method) {
				case request.MessagingSend:
					msgPublishDuration, attrs := r.msgPublishDuration.ForRecord(span)
					msgPublishDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				case request.MessagingProcess:
					msgProcessDuration, attrs := r.msgProcessDuration.ForRecord(span)
					msgProcessDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			}
		case request.EventTypeNATSClient, request.EventTypeNATSServer:
			if mr.is.NATSEnabled() {
				switch request.MessagingOperationTypeOf(span.Method) {
				case request.MessagingSend:
					msgPublishDuration, attrs := r.msgPublishDuration.ForRecord(span)
					msgPublishDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				case request.MessagingProcess:
					msgProcessDuration, attrs := r.msgProcessDuration.ForRecord(span)
					msgProcessDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			}
		case request.EventTypeAMQPClient:
			if mr.is.AMQPEnabled() {
				switch request.MessagingOperationTypeOf(span.Method) {
				case request.MessagingSend:
					msgPublishDuration, attrs := r.msgPublishDuration.ForRecord(span)
					msgPublishDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				case request.MessagingProcess:
					msgProcessDuration, attrs := r.msgProcessDuration.ForRecord(span)
					msgProcessDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
				}
			}
		case request.EventTypeGPUCudaKernelLaunch:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuKernelCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))

				ggrid, attrs := r.gpuKernelGridSize.ForRecord(span)
				ggrid.Record(ctx, float64(span.ContentLength), instrument.WithAttributeSet(attrs))

				gblock, attrs := r.gpuKernelBlockSize.ForRecord(span)
				gblock.Record(ctx, float64(span.SubType), instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaMalloc:
			if mr.is.GPUEnabled() {
				gmem, attrs := r.gpuMemoryAllocsTotal.ForRecord(span)
				gmem.Add(ctx, span.ContentLength, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaGraphLaunch:
			if mr.is.GPUEnabled() {
				ggraph, attrs := r.gpuGraphCallsTotal.ForRecord(span)
				ggraph.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaMemcpy:
			if mr.is.GPUEnabled() {
				gmem, attrs := r.gpuMemoryCopySize.ForRecord(span)
				gmem.Record(r.ctx, float64(span.ContentLength), instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaFree:
			if mr.is.GPUEnabled() {
				gmem, attrs := r.gpuMemoryFreeBytesTotal.ForRecord(span)
				gmem.Add(ctx, span.ContentLength, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaMemset:
			if mr.is.GPUEnabled() {
				gmem, attrs := r.gpuMemsetBytesTotal.ForRecord(span)
				gmem.Add(ctx, span.ContentLength, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaStreamCreate:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuStreamCreateCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaStreamDestroy:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuStreamDestroyCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaEventRecord:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuEventRecordCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaEventSynchronize:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuEventSynchronizeCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaStreamSynchronize:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuStreamSynchronizeCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaDeviceSynchronize:
			if mr.is.GPUEnabled() {
				gcalls, attrs := r.gpuDeviceSynchronizeCallsTotal.ForRecord(span)
				gcalls.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeGPUCudaHostRegister:
			if mr.is.GPUEnabled() {
				gmem, attrs := r.gpuHostRegisterBytesTotal.ForRecord(span)
				gmem.Add(ctx, span.ContentLength, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeISO8583Client, request.EventTypeISO8583Server:
			if measured && mr.is.ISO8583Enabled() {
				histogram, attrs := r.iso8583RequestDuration.ForRecord(span)
				histogram.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		case request.EventTypeDNS:
			if mr.is.DNSEnabled() {
				dnsDuration, attrs := r.dnsLookupDuration.ForRecord(span)
				dnsDuration.Record(ctx, duration, instrument.WithAttributeSet(attrs))
			}
		}
	}

	// The calls counter is separable from the latency histogram, but the two are read
	// together, so feeding one alone makes the pair disagree. Both stay out when the
	// duration is withheld.
	if measured && otelSpanMetricsAccepted(span) {
		if span.Service.Features.SpanMetrics() {
			extraAttrs := spanMetadataAttrs(span, mr.spanExtraAttrs.requests, mr.spanExtraAttrs.aliases)

			sml, attrs := r.spanMetricsLatency.ForRecord(span, extraAttrs...)
			sml.Record(ctx, duration, instrument.WithAttributeSet(attrs))

			smct, attrs := r.spanMetricsCallsTotal.ForRecord(span, extraAttrs...)
			smct.Add(ctx, 1, instrument.WithAttributeSet(attrs))
		}

		if span.Service.Features.SpanSizes() {
			extraAttrs := spanMetadataAttrs(span, mr.spanExtraAttrs.sizes, mr.spanExtraAttrs.aliases)

			smst, attrs := r.spanMetricsRequestSizeTotal.ForRecord(span, extraAttrs...)
			smst.Add(ctx, float64(span.RequestBodyLength()), instrument.WithAttributeSet(attrs))

			smst, attr := r.spanMetricsResponseSizeTotal.ForRecord(span, extraAttrs...)
			smst.Add(ctx, float64(span.ResponseBodyLength()), instrument.WithAttributeSet(attr))
		}
	}
}

func (mr *MetricsReporter) createTargetInfo(attrs *attribute.Set) {
	if mr.targetInfo == nil {
		return
	}

	mlog().Debug("Creating target.info")

	attrOpt := instrument.WithAttributeSet(*attrs)

	mr.targetInfo.Add(mr.ctx, 1, attrOpt)
}

func (mr *MetricsReporter) deleteTargetInfo(attrs *attribute.Set) {
	if attrs == nil || mr.targetInfo == nil {
		return
	}

	mlog().Debug("Deleting target.info for", "attrs", attrs)
	attrOpt := instrument.WithAttributeSet(*attrs)
	mr.targetInfo.Remove(mr.ctx, attrOpt)
}

func (mr *MetricsReporter) createTracesTargetInfo(svc *svc.Attrs, attrs *attribute.Set) {
	if mr.tracesTargetInfo == nil || !svc.Features.AnySpanMetrics() {
		return
	}

	mlog().Debug("Creating traces.target.info")

	attrOpt := instrument.WithAttributeSet(*attrs)

	mr.tracesTargetInfo.Add(mr.ctx, 1, attrOpt)
}

func (mr *MetricsReporter) deleteTracesTargetInfo(attrs *attribute.Set) {
	if attrs == nil || mr.tracesTargetInfo == nil {
		return
	}

	mlog().Debug("Deleting traces.target.info for", "attrs", attrs)

	attrOpt := instrument.WithAttributeSet(*attrs)
	mr.tracesTargetInfo.Remove(mr.ctx, attrOpt)
}

func (mr *MetricsReporter) setupPIDToServiceRelationship(pid app.PID, uid svc.UID) {
	mr.pidTracker.AddPID(pid, uid)
}

func (mr *MetricsReporter) disassociatePIDFromService(pid app.PID) (bool, svc.UID) {
	return mr.pidTracker.RemovePID(pid)
}

func (mr *MetricsReporter) reportMetrics(ctx context.Context) {
	defer mr.close()
	for {
		select {
		case <-ctx.Done():
			mr.log.Debug("context done, stopping metrics reporting")
			return
		case pe, ok := <-mr.processEvents:
			if !ok {
				mr.log.Debug("process events channel closed, stopping metrics reporting")
				return
			}
			mr.onProcessEvent(&pe)
		case spans, ok := <-mr.input:
			if !ok {
				mr.log.Debug("input channel closed, stopping metrics reporting")
				return
			}
			mr.onSpan(spans)
		}
	}
}

func (mr *MetricsReporter) resourceAttrsForService(service *svc.Attrs) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String(string(attr.Instance), service.UID.Instance),
		attribute.String(string(attr.Job), service.Job()),
	}

	attrs = append(attrs, otelcfg.GetAppResourceAttrs(&mr.nodeMeta, service)...)
	attrs = append(attrs, otelcfg.ResourceAttrsFromEnv(service)...)
	return otelcfg.FilterResourceAttrs(attrs, mr.userAttribSelection)
}

func (mr *MetricsReporter) ensureTargetMetrics(service *svc.Attrs) *TargetMetrics {
	if service == nil {
		return nil
	}

	if targetMetrics, ok := mr.targetMetrics[service.UID]; ok {
		return targetMetrics
	}

	targetMetrics := &TargetMetrics{}

	targetMetrics.resourceAttributes = attribute.NewSet(mr.resourceAttrsForService(service)...)

	if service.Features.AnySpanMetrics() {
		targetMetrics.tracesResourceAttributes = mr.tracesResourceAttributes(service)
	} else {
		targetMetrics.tracesResourceAttributes = *attribute.EmptySet()
	}

	mr.targetMetrics[service.UID] = targetMetrics

	return targetMetrics
}

func (mr *MetricsReporter) createTargetMetricData(svc *svc.Attrs, targetMetrics *TargetMetrics) {
	mr.createTargetInfo(&targetMetrics.resourceAttributes)
	mr.createTracesTargetInfo(svc, &targetMetrics.tracesResourceAttributes)
}

func (mr *MetricsReporter) createTargetMetrics(service *svc.Attrs) {
	if service == nil {
		return
	}

	if !service.ExportModes.CanExportMetrics() {
		return
	}

	targetMetrics := mr.ensureTargetMetrics(service)

	if targetMetrics == nil {
		return
	}

	mr.createEventMetrics(service, targetMetrics)
}

func (mr *MetricsReporter) deleteTargetMetricData(targetMetrics *TargetMetrics) {
	mr.deleteTargetInfo(&targetMetrics.resourceAttributes)
	mr.deleteTracesTargetInfo(&targetMetrics.tracesResourceAttributes)
}

func (mr *MetricsReporter) deleteTargetMetrics(uid *svc.UID) {
	if uid == nil {
		return
	}

	targetMetrics, ok := mr.targetMetrics[*uid]

	if !ok {
		return
	}

	mr.deleteEventMetrics(targetMetrics)

	delete(mr.targetMetrics, *uid)
}

func (mr *MetricsReporter) onProcessEvent(pe *exec.ProcessEvent) {
	snap := pe.ServiceFile().ServiceAttrs()
	pid := pe.File.Pid()
	mr.log.Debug("Received new process event", "event type", pe.Type, "pid", pid, "attrs", snap.UID)

	if pe.Type == exec.ProcessEventCreated {
		uid := snap.UID

		// Handle the case when the PID changed its feathers, e.g. got new metadata impacting the service name.
		// There's no new PID, just an update to the metadata.
		if staleUID, exists := mr.pidTracker.TracksPID(pid); exists && !staleUID.Equals(&uid) {
			mr.log.Debug("updating older service definition", "from", staleUID, "new", uid)
			mr.pidTracker.ReplaceUID(staleUID, uid)
			mr.deleteTargetMetrics(&staleUID)
			// Other PIDs may already report the new UID. Recreating its target metrics
			// without deleting them first would add 1 again to the target.info counter.
			mr.deleteTargetMetrics(&uid)
			mr.createTargetMetrics(&snap)
			// we don't setup the pid again, we just replaced the metrics it's associated with
			return
		}

		// Handle the case when we have new labels for same service
		// It could be a brand new PID with this information, so we fall through after deleting
		// the old target info
		if _, ok := mr.targetMetrics[uid]; ok {
			mr.log.Debug("updating stale attributes for", "service", uid)
			mr.deleteTargetMetrics(&uid)
		}

		mr.createTargetMetrics(&snap)
		mr.setupPIDToServiceRelationship(pid, snap.UID)
	} else {
		if deleted, origUID := mr.disassociatePIDFromService(pid); deleted {
			// We only need the UID to look up in the pool, no need to cache
			// the whole of the attrs in the pidTracker
			mlog().Debug("deleting infos for", "pid", pid, "attrs", origUID)

			mr.deleteTargetMetrics(&origUID)
		}
	}
}

func (mr *MetricsReporter) onSpan(spans []request.Span) {
	for i := range spans {
		s := &spans[i]
		if s.InternalSignal() {
			continue
		}
		if !s.Service.ExportModes.CanExportMetrics() {
			continue
		}
		// If we are ignoring this span because of route patterns or disabled features, don't do anything
		if !s.Service.Features.AppOrSpan() || request.IgnoreMetricsFor(s, mr.is) {
			continue
		}

		reporter, err := mr.reporters.For(&s.Service)
		if err != nil {
			mlog().Error("unexpected error creating OTEL resource. Ignoring metric",
				"error", err, "service", s.Service.UID)
			continue
		}
		reporter.record(s, mr)
	}
}

func cleanupMetrics(ctx context.Context, m *Expirer[*request.Span, instrument.Float64Histogram, float64]) {
	if m != nil {
		m.RemoveAllMetrics(ctx)
	}
}

func cleanupCounterMetrics(ctx context.Context, m *Expirer[*request.Span, instrument.Int64Counter, int64]) {
	if m != nil {
		m.RemoveAllMetrics(ctx)
	}
}

func cleanupFloatCounterMetrics(ctx context.Context, m *Expirer[*request.Span, instrument.Float64Counter, float64]) {
	if m != nil {
		m.RemoveAllMetrics(ctx)
	}
}

func (r *Metrics) recordMCPSession(span *request.Span, t request.Timings) {
	if r.mcpSessions == nil {
		return
	}
	mcp := span.MCP()
	if mcp == nil || mcp.SessionID == "" {
		return
	}

	isClient := span.Type == request.EventTypeHTTPClient
	r.mcpSessions.Record(mcp.SessionID, isClient, span, t)
}

func (r *Metrics) closeMCPSession(sess *mcpsession.Session, client bool) {
	synth := sess.SyntheticSpan()
	if client {
		hist, attrs := r.mcpClientSessionDuration.ForRecord(synth)
		hist.Record(r.ctx, sess.Duration().Seconds(), instrument.WithAttributeSet(attrs))
		return
	}
	hist, attrs := r.mcpServerSessionDuration.ForRecord(synth)
	hist.Record(r.ctx, sess.Duration().Seconds(), instrument.WithAttributeSet(attrs))
}

func (r *Metrics) closeAllMCPSessions() {
	if r.mcpSessions == nil {
		return
	}
	r.mcpSessions.CloseAll(r.closeMCPSession)
}

func (r *Metrics) cleanupAllMetricsInstances() {
	r.closeAllMCPSessions()
	if r.cancel != nil {
		// stops the background MCP session expiry of this metric set
		r.cancel()
	}
	cleanupMetrics(r.ctx, r.httpDuration)
	cleanupMetrics(r.ctx, r.httpClientDuration)
	cleanupMetrics(r.ctx, r.grpcDuration)
	cleanupMetrics(r.ctx, r.grpcClientDuration)
	cleanupMetrics(r.ctx, r.dbClientDuration)
	cleanupMetrics(r.ctx, r.dbServerDuration)
	cleanupMetrics(r.ctx, r.msgPublishDuration)
	cleanupMetrics(r.ctx, r.msgProcessDuration)
	cleanupMetrics(r.ctx, r.httpRequestSize)
	cleanupMetrics(r.ctx, r.httpResponseSize)
	cleanupMetrics(r.ctx, r.httpClientRequestSize)
	cleanupMetrics(r.ctx, r.httpClientResponseSize)
	cleanupMetrics(r.ctx, r.spanMetricsLatency)
	cleanupCounterMetrics(r.ctx, r.spanMetricsCallsTotal)
	cleanupFloatCounterMetrics(r.ctx, r.spanMetricsRequestSizeTotal)
	cleanupFloatCounterMetrics(r.ctx, r.spanMetricsResponseSizeTotal)
	cleanupCounterMetrics(r.ctx, r.gpuKernelCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuGraphCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuMemoryAllocsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuMemoryFreeBytesTotal)
	cleanupCounterMetrics(r.ctx, r.gpuMemsetBytesTotal)
	cleanupCounterMetrics(r.ctx, r.gpuStreamCreateCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuStreamDestroyCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuEventRecordCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuEventSynchronizeCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuStreamSynchronizeCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuDeviceSynchronizeCallsTotal)
	cleanupCounterMetrics(r.ctx, r.gpuHostRegisterBytesTotal)
	cleanupMetrics(r.ctx, r.gpuKernelGridSize)
	cleanupMetrics(r.ctx, r.gpuKernelBlockSize)
	cleanupMetrics(r.ctx, r.gpuMemoryCopySize)
	cleanupMetrics(r.ctx, r.dnsLookupDuration)
	cleanupMetrics(r.ctx, r.iso8583RequestDuration)
	cleanupMetrics(r.ctx, r.genAIClientDuration)
	cleanupMetrics(r.ctx, r.genAIInputTokenUsage)
	cleanupMetrics(r.ctx, r.genAIOutputTokenUsage)
	cleanupMetrics(r.ctx, r.mcpClientOperationDuration)
	cleanupMetrics(r.ctx, r.mcpServerOperationDuration)
}
