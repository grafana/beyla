// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package global // import "go.opentelemetry.io/obi/pkg/pipe/global"

import (
	"context"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/cloud"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/docker"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/exceptions"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/connector"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	netebpf "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/pipe/rdns"
	statsebpf "go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/selection"
)

// ContextInfo stores some context information that must be shared across some nodes of the
// processing graph.
type ContextInfo struct {
	// NodeMeta of the node (physical, VM, cloud instance...) running OBI.
	// Including the HostID and other host metadata Attributes
	NodeMeta metadata.NodeMeta

	// AppO11y stores context information that is only required for application observability.
	// Its values must be initialized by the App O11y code and shouldn't be accessed from the
	// NetO11y part.
	AppO11y AppO11y
	// Metrics  that are internal to the pipe components
	Metrics imetrics.Reporter
	// Prometheus connection manager to coordinate metrics exposition from diverse nodes
	Prometheus *connector.PrometheusManager
	// MetricAttributeGroups will selectively enable or disable diverse groups of attributes
	// in the metric exporters
	MetricAttributeGroups attributes.AttrGroups
	// K8sInformer enables direct access to the Kubernetes ContainerStore
	K8sInformer *kube.MetadataProvider
	// DockerMetadata stores per-PID information of docker containers
	DockerMetadata *docker.ContainerStore
	// ECSInventory is shared by endpoint resolution and process metadata enrichment.
	// TODO: add AWS name resolution features to network metrics
	CloudMetaInventory *cloud.Inventory
	// EBPFReverseDNS is shared by the network and stats pipelines.
	EBPFReverseDNS *rdns.EBPFLookup

	// GPUProcesses is shared by the application pipeline, which tracks the
	// instrumented processes in it, and by the GPU device metrics. It is nil
	// when the GPU device metrics are disabled.
	GPUProcesses *gpuolly.Processes

	// OverrideAppExportQueue allows overriding the output queue of the application exporter
	// to connect your own application exporters outside the OBI code base. If left unset, OBI will
	// create its own private queue.
	// This is useful when OBI runs in vendored mode
	OverrideAppExportQueue *msg.Queue[[]request.Span]

	// ExternalSpanExport indicates whether spans are exported
	// by a consumer outside OBI's own exporters.
	ExternalSpanExport bool

	// ExceptionInput carries capture-time events independently of span sampling.
	ExceptionInput *msg.Queue[[]exceptions.Event]

	// OverrideNetExportQueue allows overriding the output queue of the network exporter
	// to connect your own network exporters outside the OBI code base. If left unset, OBI will
	// create its own private queue.
	// This is useful when OBI runs in vendored mode
	OverrideNetExportQueue *msg.Queue[[]*netebpf.Record]

	// OverrideStatsExportQueue allows overriding the output queue of the stat exporter
	// to connect your own stat exporters outside the OBI code base. If left unset, OBI will
	// create its own private queue.
	// This is useful when OBI runs in vendored mode
	OverrideStatsExportQueue *msg.Queue[[]*statsebpf.Stat]

	// ExtraResourceAttributes allows extending (or overriding) the reported resource attributes in the traces exporters
	ExtraResourceAttributes []attribute.KeyValue

	// OTELMetricsExporter allows sharing the same OTEL exporter through diverse metrics export nodes (Application, Network...)
	OTELMetricsExporter *otelcfg.MetricsExporterInstancer

	// DynamicSelector, when set, restricts App O11y, NetO11y, and StatsO11y signals to
	// the runtime-selected targets for each signal view. Pass via instrumenter.WithDynamicSelector.
	DynamicSelector selection.MultiSignalPIDSelector
	CriteriaUpdates *services.CriteriaUpdates
}

// AppO11y stores context information that is only required for application observability.
type AppO11y struct {
	// ReportRoutes sets whether the metrics should set the http.route attribute
	ReportRoutes bool
	// EBPFEventContext provides shared eBPF maps to application observability nodes.
	EBPFEventContext *ebpfcommon.EBPFEventContext
}

func NewEBPFReverseDNS(ctx context.Context, ebpfCfg *config.EBPFTracer, cfgs ...*rdns.ReverseDNS) *rdns.EBPFLookup {
	return rdns.NewEBPFLookup(ctx, ebpfCfg, cfgs...)
}
