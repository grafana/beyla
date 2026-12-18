// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package attributes // import "go.opentelemetry.io/obi/pkg/export/attributes"

import (
	"maps"

	"go.opentelemetry.io/otel/attribute"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

// AttrGroups will let enabling by default some groups of attributes under
// given circumstances. For example, will let enabling kubernetes metadata attributes
// only if OBI is running under Kubernetes and kube metadata is enabled.
type AttrGroups int

const (
	UndefinedGroup  = AttrGroups(0)
	GroupKubernetes = AttrGroups(1 << iota)
	GroupContainer
	GroupPrometheus
	GroupHTTPRoutes
	GroupNetIfaceDirection
	GroupNetCIDR
	GroupTraces
	GroupApp
	GroupNet
	GroupNetKube
	GroupAppKube
	GroupServerInfo
	GroupHTTPClientInfo
	GroupGRPCClientInfo
	GroupHTTPCommon
	GroupHost
	GroupMessaging
	GroupNetGeoIP
	GroupStats
	GroupStatsKube
	GroupStatsCIDR
	GroupStatsGeoIP
)

// Has reports whether any bit of groups is set, not whether all of them are.
func (e *AttrGroups) Has(groups AttrGroups) bool {
	return *e&groups != 0
}

func (e *AttrGroups) Add(groups AttrGroups) {
	*e |= groups
}

// Any new metric and attribute must be added here to be matched from the user-provided wildcard
// selectors of the attributes.select section
func getDefinitions(
	groups AttrGroups,
	extraGroupAttributes GroupAttributes,
) map[Section]AttrReportGroup {
	kubeEnabled := groups.Has(GroupKubernetes)
	containerEnabled := groups.Has(GroupContainer)
	promEnabled := groups.Has(GroupPrometheus)
	ifaceDirEnabled := groups.Has(GroupNetIfaceDirection)
	cidrEnabled := groups.Has(GroupNetCIDR)
	geoipEnabled := groups.Has(GroupNetGeoIP)
	statsCIDREnabled := groups.Has(GroupStatsCIDR)
	statsGeoIPEnabled := groups.Has(GroupStatsGeoIP)

	// attributes to be reported exclusively for prometheus exporters
	prometheusAttributes := NewAttrReportGroup(
		!promEnabled,
		nil,
		map[attr.Name]Default{
			attr.Instance:         true,
			attr.Job:              true,
			attr.ServiceNamespace: false,
		},
		extraGroupAttributes[GroupPrometheus],
	)

	appContainerAttributes := NewAttrReportGroup(
		!containerEnabled,
		nil,
		map[attr.Name]Default{
			attr.ContainerName: true,
			attr.ContainerID:   false,
		},
		extraGroupAttributes[GroupContainer],
	)

	// network metrics attributes
	networkAttributes := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.Direction:       true,
			attr.OBIIP:           false,
			attr.Transport:       false,
			attr.SrcAddress:      false,
			attr.DstAddress:      false,
			attr.SrcPort:         false,
			attr.DstPort:         false,
			attr.SrcName:         false,
			attr.DstName:         false,
			attr.ServerPort:      false,
			attr.ClientPort:      false,
			attr.SrcZone:         false,
			attr.DstZone:         false,
			attr.NetworkType:     false,
			attr.NetworkProtocol: false,
			attr.IfaceDirection:  Default(ifaceDirEnabled),
			attr.Iface:           Default(ifaceDirEnabled),
		},
		extraGroupAttributes[GroupNet],
	)

	// stat metrics attributes
	statsAttributes := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.OBIIP:      false,
			attr.SrcAddress: true,
			attr.DstAddress: true,
			attr.SrcPort:    false,
			attr.DstPort:    false,
			attr.SrcName:    false,
			attr.DstName:    false,
			attr.SrcZone:    false,
			attr.DstZone:    false,
		},
		extraGroupAttributes[GroupStats],
	)

	// attributes to be reported exclusively for network metrics when
	// kubernetes metadata is enabled
	networkKubeAttributes := NewAttrReportGroup(
		!kubeEnabled,
		nil,
		map[attr.Name]Default{
			attr.K8sSrcOwnerName:      true,
			attr.K8sSrcOwnerType:      true,
			attr.K8sSrcNamespace:      true,
			attr.K8sDstOwnerName:      true,
			attr.K8sDstOwnerType:      true,
			attr.K8sDstNamespace:      true,
			attr.K8sClusterName:       true,
			attr.K8sSrcName:           false,
			attr.K8sSrcType:           false,
			attr.K8sSrcNodeIP:         false,
			attr.K8sSrcNodeName:       false,
			attr.K8sDstName:           false,
			attr.K8sDstType:           false,
			attr.K8sDstNodeIP:         false,
			attr.K8sDstNodeName:       false,
			attr.ServiceName:          false,
			attr.ServiceNamespace:     false,
			attr.ServicePeerName:      false,
			attr.ServicePeerNamespace: false,
		},
		extraGroupAttributes[GroupNetKube],
	)

	// attributes to be reported exclusively for stat metrics when
	// kubernetes metadata is enabled
	statsKubeAttributes := NewAttrReportGroup(
		!kubeEnabled,
		nil,
		map[attr.Name]Default{
			attr.K8sSrcOwnerName:      true,
			attr.K8sSrcOwnerType:      true,
			attr.K8sSrcNamespace:      true,
			attr.K8sDstOwnerName:      true,
			attr.K8sDstOwnerType:      true,
			attr.K8sDstNamespace:      true,
			attr.K8sClusterName:       true,
			attr.K8sSrcName:           false,
			attr.K8sSrcType:           false,
			attr.K8sSrcNodeIP:         false,
			attr.K8sSrcNodeName:       false,
			attr.K8sDstName:           false,
			attr.K8sDstType:           false,
			attr.K8sDstNodeIP:         false,
			attr.K8sDstNodeName:       false,
			attr.ServiceName:          false,
			attr.ServiceNamespace:     false,
			attr.ServicePeerName:      false,
			attr.ServicePeerNamespace: false,
		},
		extraGroupAttributes[GroupStatsKube],
	)

	// stat CIDR attributes are only enabled if the stats CIDRs configuration
	// is defined
	statsCIDR := NewAttrReportGroup(
		!statsCIDREnabled,
		nil,
		map[attr.Name]Default{
			attr.DstCIDR: true,
			attr.SrcCIDR: true,
		},
		extraGroupAttributes[GroupStatsCIDR],
	)

	statsGeoIP := NewAttrReportGroup(
		!statsGeoIPEnabled,
		nil,
		map[attr.Name]Default{
			attr.SrcCountry: true,
			attr.DstCountry: true,
			attr.SrcASN:     true,
			attr.DstASN:     true,
		},
		extraGroupAttributes[GroupStatsGeoIP],
	)

	// network CIDR attributes are only enabled if the CIDRs configuration
	// is defined
	networkCIDR := NewAttrReportGroup(
		!cidrEnabled,
		nil,
		map[attr.Name]Default{
			attr.DstCIDR: true,
			attr.SrcCIDR: true,
		},
		extraGroupAttributes[GroupNetCIDR],
	)

	networkGeoIP := NewAttrReportGroup(
		!geoipEnabled,
		nil,
		map[attr.Name]Default{
			attr.SrcCountry: true,
			attr.DstCountry: true,
			attr.SrcASN:     true,
			attr.DstASN:     true,
		},
		extraGroupAttributes[GroupNetGeoIP],
	)

	// networkInterZone* supports the same attributes as
	// network* counterpart, but all of them disabled by default, to keep cardinality low
	networkInterZone := copyDisabled(networkAttributes)
	networkInterZone.Attributes[attr.K8sClusterName] = true
	networkInterZoneKube := copyDisabled(networkKubeAttributes)
	networkInterZoneCIDR := copyDisabled(networkCIDR)
	// only src and dst zone are enabled by default
	networkInterZone.Attributes[attr.SrcZone] = true
	networkInterZone.Attributes[attr.DstZone] = true

	// attributes to be reported exclusively for application metrics when
	// kubernetes metadata is enabled
	appKubeAttributes := NewAttrReportGroup(
		!kubeEnabled,
		nil,
		map[attr.Name]Default{
			attr.K8sNamespaceName:   true,
			attr.K8sPodName:         true,
			attr.K8sContainerName:   true,
			attr.K8sDeploymentName:  true,
			attr.K8sReplicaSetName:  true,
			attr.K8sDaemonSetName:   true,
			attr.K8sJobName:         true,
			attr.K8sCronJobName:     true,
			attr.K8sStatefulSetName: true,
			attr.K8sNodeName:        true,
			attr.K8sPodUID:          true,
			attr.K8sPodStartTime:    true,
			attr.K8sClusterName:     true,
			attr.K8sOwnerName:       true,
			attr.K8sKind:            true,
		},
		extraGroupAttributes[GroupAppKube],
	)

	spanMetricsAttributes := AttrReportGroup{}

	// The semantic conventions define service.name and service.namespace as
	// resource attributes, and OBI reports them there. They are also available
	// as metric-level attributes for backends that read service identity off
	// the series instead of joining through target_info.
	appAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{
			&prometheusAttributes,
			&appKubeAttributes,
			&appContainerAttributes,
		},
		map[attr.Name]Default{
			attr.ServiceName:      false,
			attr.ServiceNamespace: false,
		},
		extraGroupAttributes[GroupApp],
	)

	jvmMemoryAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.JVMMemoryType:     true,
			attr.JVMMemoryPoolName: true,
		},
		nil,
	)

	jvmThreadAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.JVMThreadDaemon: true,
		},
		nil,
	)

	jvmGCAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.JVMGCName:   true,
			attr.JVMGCAction: true,
		},
		nil,
	)

	nodejsEventLoopTimeAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.NodejsEventLoopState: true,
		},
		nil,
	)

	v8jsGCAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.V8JSGCType: true,
		},
		nil,
	)

	v8jsHeapSpaceAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.V8JSHeapSpaceName: true,
		},
		nil,
	)

	v8jsResourceAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.V8JSResourceType: true,
		},
		nil,
	)

	httpRoutes := NewAttrReportGroup(
		!groups.Has(GroupHTTPRoutes),
		nil,
		map[attr.Name]Default{
			attr.HTTPRoute: true,
		},
		extraGroupAttributes[GroupHTTPRoutes],
	)

	httpClientRoutes := NewAttrReportGroup(
		!groups.Has(GroupHTTPRoutes),
		nil,
		map[attr.Name]Default{
			attr.HTTPUrlTemplate: true,
		},
		nil,
	)

	// Semconv makes url.template opt-in on the stable client duration metric,
	// and conditionally required only on the development body-size metrics.
	httpClientDurationRoutes := NewAttrReportGroup(
		!groups.Has(GroupHTTPRoutes),
		nil,
		map[attr.Name]Default{
			attr.HTTPUrlTemplate: false,
		},
		nil,
	)

	serverInfo := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.ServerAddr: true,
			attr.ServerPort: true,
		},
		extraGroupAttributes[GroupServerInfo],
	)

	httpServerInfo := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.ServerAddr: false,
			attr.ServerPort: false,
		},
		extraGroupAttributes[GroupServerInfo],
	)

	httpClientInfo := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.ServerAddr: true,
			attr.ServerPort: true,
		},
		extraGroupAttributes[GroupHTTPClientInfo],
	)

	grpcClientInfo := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.ServerAddr: true,
			attr.ServerPort: true,
		},
		extraGroupAttributes[GroupGRPCClientInfo],
	)

	httpCommon := NewAttrReportGroup(
		false,
		nil,
		map[attr.Name]Default{
			attr.HTTPRequestMethod:      true,
			attr.HTTPURLScheme:          true,
			attr.HTTPResponseStatusCode: true,
			attr.ErrorType:              true,
			attr.NetworkProtocolVersion: false,
		},
		extraGroupAttributes[GroupHTTPCommon],
	)

	messagingAttributes := NewAttrReportGroup(
		false,
		[]*AttrReportGroup{&appAttributes},
		map[attr.Name]Default{
			attr.MessagingSystem:        true,
			attr.MessagingDestination:   true,
			attr.MessagingOpName:        true,
			attr.ServerAddr:             true,
			attr.ErrorType:              true,
			attr.MessagingConsumerGroup: true,
			attr.MessagingSubscription:  true,
		},
		extraGroupAttributes[GroupMessaging],
	)

	defs := map[Section]AttrReportGroup{
		NetworkFlow.Section: {
			SubGroups: []*AttrReportGroup{&networkAttributes, &networkCIDR, &networkGeoIP, &networkKubeAttributes},
		},
		NetworkFlowPackets.Section: {
			SubGroups: []*AttrReportGroup{&networkAttributes, &networkCIDR, &networkGeoIP, &networkKubeAttributes},
		},
		NetworkInterZone.Section: {
			SubGroups: []*AttrReportGroup{&networkInterZone, &networkInterZoneCIDR, &networkGeoIP, &networkInterZoneKube},
		},
		HTTPServerDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &httpCommon, &httpRoutes, &httpServerInfo},
			Attributes: map[attr.Name]Default{
				attr.HTTPUrlPath: false,
				attr.ClientAddr:  false,
			},
		},
		HTTPServerRequestSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &httpCommon, &httpRoutes, &httpServerInfo},
			Attributes: map[attr.Name]Default{
				attr.NetworkProtocolVersion: true,
			},
		},
		HTTPServerResponseSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &httpCommon, &httpRoutes, &httpServerInfo},
			Attributes: map[attr.Name]Default{
				attr.NetworkProtocolVersion: true,
			},
		},
		HTTPClientDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &httpCommon, &httpClientDurationRoutes, &httpClientInfo},
			Attributes: map[attr.Name]Default{
				attr.HTTPUrlPath: false,
			},
		},
		HTTPClientRequestSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &httpCommon, &httpClientRoutes, &httpClientInfo},
			Attributes: map[attr.Name]Default{
				attr.NetworkProtocolVersion: true,
			},
		},
		HTTPClientResponseSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &httpCommon, &httpClientRoutes, &httpClientInfo},
			Attributes: map[attr.Name]Default{
				attr.NetworkProtocolVersion: true,
			},
		},
		RPCClientDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &grpcClientInfo},
			Attributes: map[attr.Name]Default{
				attr.RPCMethod:             true,
				attr.RPCSystem:             true,
				attr.RPCResponseStatusCode: true,
				attr.ErrorType:             true,
			},
		},
		RPCServerDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &serverInfo},
			Attributes: map[attr.Name]Default{
				attr.RPCMethod:             true,
				attr.RPCSystem:             true,
				attr.RPCResponseStatusCode: true,
				attr.ErrorType:             true,
			},
		},
		DBClientDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.ServerAddr:           true,
				attr.ServerPort:           true,
				attr.DBOperation:          true,
				attr.DBSystemName:         true,
				attr.ErrorType:            true,
				attr.DBCollectionName:     true,
				attr.DBNamespace:          true,
				attr.DBResponseStatusCode: true,
			},
		},
		DBServerDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &serverInfo},
			Attributes: map[attr.Name]Default{
				attr.ClientAddr:           false,
				attr.DBOperation:          true,
				attr.DBSystemName:         true,
				attr.ErrorType:            true,
				attr.DBCollectionName:     true,
				attr.DBNamespace:          true,
				attr.DBResponseStatusCode: true,
			},
		},
		MessagingPublishDuration.Section: {
			SubGroups: []*AttrReportGroup{&messagingAttributes},
			Attributes: map[attr.Name]Default{
				attr.MessagingOpType: true,
			},
		},
		MessagingProcessDuration.Section: {
			SubGroups: []*AttrReportGroup{&messagingAttributes},
		},
		Traces.Section: {
			Attributes: map[attr.Name]Default{
				attr.DNSQuestionName: true,
				attr.DBQueryText:     false,
				attr.GraphQLDocument: false,
				// url.query is Conditionally Required by OTel semconv (emitted when a query string is present).
				// You can opt out via attributes.select.traces.exclude: [url.query].
				attr.HTTPUrlQuery:           true,
				attr.GenAIInput:             false,
				attr.GenAIOutput:            false,
				attr.GenAIInstructions:      false,
				attr.GenAIMetadata:          false,
				attr.GenAITools:             false,
				attr.GenAIToolCallArguments: false,
				attr.GenAIToolCallResult:    false,
				attr.GenAIResponseError:     false,
				attr.OpenAIRequestQuestions: false,
				attr.DBResponseError:        false,
				// Conditionally Required or Recommended by OTel semconv, so emitted
				// by default. Opt out via attributes.select.traces.exclude.
				attr.ErrorType:              true,
				attr.HTTPRequestMethodOrig:  true,
				attr.DBQuerySummary:         true,
				attr.UserAgentOriginal:      true,
				attr.NetworkPeerAddress:     true,
				attr.NetworkPeerPort:        true,
				attr.NetworkProtocolVersion: true,

				// Development-stability attributes, off by default so they do not hold
				// back the stability of the span conventions that carry them.
				attr.ServicePeerName:         false,
				attr.HTTPRequestBodySize:     false,
				attr.HTTPResponseBodySize:    false,
				attr.OBIHTTPResponseObserved: false,
				attr.HTTPUrlTemplate:         false,
			},
		},
		GPUCudaKernelLaunchCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaGraphLaunchCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaKernelGridSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaKernelBlockSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaMemoryAllocations.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &appKubeAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaMemoryCopies.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaMemcpyKind:  true,
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaMemoryFreeBytes.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes, &appKubeAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaMemsetBytes.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaStreamCreateCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaStreamDestroyCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaEventRecordCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaEventSynchronizeCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaStreamSynchronizeCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaDeviceSynchronizeCalls.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		GPUCudaHostRegisterBytes.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CudaDeviceIndex: true,
				attr.CudaDeviceUUID:  true,
				attr.CudaDeviceModel: true,
			},
		},
		DNSLookupDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.DNSQuestionName: false,
				attr.ErrorType:       true,
			},
		},
		ISO8583RequestDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.ISO8583MTI:            true,
				attr.ISO8583DurationSource: true,
				attr.ISO8583Kind:           true,
				attr.ISO8583AuthOutcome:    true,
			},
		},
		GenAIClientInputTokenUsage.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.GenAIOperationName:  true,
				attr.GenAIProviderName:   true,
				attr.GenAITokenTypeInput: true,
				attr.GenAIRequestModel:   true,
				attr.GenAIResponseModel:  true,
				attr.ServerPort:          true,
				attr.ServerAddr:          true,
			},
		},
		GenAIClientOutputTokenUsage.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.GenAIOperationName:   true,
				attr.GenAIProviderName:    true,
				attr.GenAITokenTypeOutput: true,
				attr.GenAIRequestModel:    true,
				attr.GenAIResponseModel:   true,
				attr.ServerPort:           true,
				attr.ServerAddr:           true,
			},
		},
		GenAIClientOperationDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.GenAIOperationName: true,
				attr.GenAIProviderName:  true,
				attr.GenAIRequestModel:  true,
				attr.GenAIResponseModel: true,
				attr.ErrorType:          true,
				attr.ServerPort:         true,
				attr.ServerAddr:         true,
			},
		},
		MCPClientOperationDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.MCPMethodName:         true,
				attr.MCPProtocolVersion:    true,
				attr.GenAIToolName:         true,
				attr.GenAIPromptName:       true,
				attr.ErrorType:             true,
				attr.RPCResponseStatusCode: true,
				attr.ServerAddr:            true,
				attr.ServerPort:            true,
				// mcp.resource.uri is opt-in upstream: a resource URI is
				// unbounded, so it stays out of the default label set.
				attr.MCPResourceURI: false,
			},
		},
		MCPServerOperationDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.MCPMethodName:         true,
				attr.MCPProtocolVersion:    true,
				attr.GenAIToolName:         true,
				attr.GenAIPromptName:       true,
				attr.ErrorType:             true,
				attr.RPCResponseStatusCode: true,
				attr.MCPResourceURI:        false,
			},
		},
		MCPClientSessionDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.ErrorType:          true,
				attr.MCPProtocolVersion: true,
				attr.ServerAddr:         true,
				attr.ServerPort:         true,
			},
		},
		MCPServerSessionDuration.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.ErrorType:          true,
				attr.MCPProtocolVersion: true,
			},
		},
		GoRuntimeMemoryGCGoal.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		GoRuntimeGoroutineCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		GoRuntimeMemoryGCPauseDuration.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		GoRuntimeScheduleDuration.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetProcessCPUCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetProcessCPUTime.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CPUMode: true,
			},
		},
		DotnetGCHeapSize.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.DotnetGCHeapGeneration: true,
			},
		},
		DotnetGCHeapFragmentation.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.DotnetGCHeapGeneration: true,
			},
		},
		DotnetGCCollections.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.DotnetGCHeapGeneration: true,
			},
		},
		DotnetProcessMemoryWorkingSet.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetGCCommittedMemory.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetThreadPoolThreadCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetThreadPoolQueueLength.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetTimerCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetAssemblyCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetGCHeapTotalAllocated.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetGCPauseTime.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetJITCompiledILSize.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetJITCompiledMethods.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetJITCompilationTime.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetThreadPoolWorkItemCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetMonitorLockContentions.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		DotnetExceptions.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{attr.ErrorType: true},
		},
		CPythonGCCollections.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CPythonGCGeneration: true,
			},
		},
		CPythonGCCollectedObjects.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CPythonGCGeneration: true,
			},
		},
		CPythonGCUncollectableObjects.Section: {
			SubGroups: []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{
				attr.CPythonGCGeneration: true,
			},
		},
		JVMMemoryUsed.Section: {
			SubGroups:  []*AttrReportGroup{&jvmMemoryAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMMemoryCommitted.Section: {
			SubGroups:  []*AttrReportGroup{&jvmMemoryAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMMemoryLimit.Section: {
			SubGroups:  []*AttrReportGroup{&jvmMemoryAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMMemoryUsedAfterLastGC.Section: {
			SubGroups:  []*AttrReportGroup{&jvmMemoryAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMClassLoaded.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMClassUnloaded.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMClassCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMThreadCount.Section: {
			SubGroups:  []*AttrReportGroup{&jvmThreadAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMCPUTime.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMCPUCount.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMCPURecentUtilization.Section: {
			SubGroups:  []*AttrReportGroup{&appAttributes},
			Attributes: map[attr.Name]Default{},
		},
		JVMGCDuration.Section: {
			SubGroups:  []*AttrReportGroup{&jvmGCAttributes},
			Attributes: map[attr.Name]Default{},
		},
		NodejsEventLoopTime.Section: {
			SubGroups:  []*AttrReportGroup{&nodejsEventLoopTimeAttributes},
			Attributes: map[attr.Name]Default{},
		},
		V8JSGCDuration.Section: {
			SubGroups:  []*AttrReportGroup{&v8jsGCAttributes},
			Attributes: map[attr.Name]Default{},
		},
		V8JSMemoryHeapLimit.Section: {
			SubGroups:  []*AttrReportGroup{&v8jsHeapSpaceAttributes},
			Attributes: map[attr.Name]Default{},
		},
		V8JSMemoryHeapUsed.Section: {
			SubGroups:  []*AttrReportGroup{&v8jsHeapSpaceAttributes},
			Attributes: map[attr.Name]Default{},
		},
		V8JSMemoryHeapSpaceAvailableSize.Section: {
			SubGroups:  []*AttrReportGroup{&v8jsHeapSpaceAttributes},
			Attributes: map[attr.Name]Default{},
		},
		V8JSMemoryHeapSpacePhysicalSize.Section: {
			SubGroups:  []*AttrReportGroup{&v8jsHeapSpaceAttributes},
			Attributes: map[attr.Name]Default{},
		},
		V8JSResourceActive.Section: {
			SubGroups:  []*AttrReportGroup{&v8jsResourceAttributes},
			Attributes: map[attr.Name]Default{},
		},
		StatTCPRtt.Section: {
			SubGroups: []*AttrReportGroup{&statsAttributes, &statsKubeAttributes, &statsCIDR, &statsGeoIP},
			Attributes: map[attr.Name]Default{
				attr.NetworkTCPHandshakeRole: false,
			},
		},
		StatTCPFailedConnections.Section: {
			SubGroups: []*AttrReportGroup{&statsAttributes, &statsKubeAttributes, &statsCIDR, &statsGeoIP},
			Attributes: map[attr.Name]Default{
				attr.TCPFailedConnectionReason: false,
				attr.NetworkTCPHandshakeRole:   false,
			},
		},
		StatTCPRetransmits.Section: {
			SubGroups: []*AttrReportGroup{&statsAttributes, &statsKubeAttributes, &statsCIDR, &statsGeoIP},
			Attributes: map[attr.Name]Default{
				attr.NetworkTCPHandshakeRole: false,
			},
		},
		StatTCPIo.Section: {
			SubGroups: []*AttrReportGroup{&statsAttributes, &statsKubeAttributes, &statsCIDR, &statsGeoIP},
			Attributes: map[attr.Name]Default{
				attr.NetworkIoDirection:      true,
				attr.NetworkTCPHandshakeRole: false,
			},
		},
		StatTCPSuccessfulConnections.Section: {
			SubGroups: []*AttrReportGroup{&statsAttributes, &statsKubeAttributes, &statsCIDR, &statsGeoIP},
			Attributes: map[attr.Name]Default{
				attr.NetworkTCPHandshakeRole: false,
			},
		},
		StatTCPResets.Section: {
			SubGroups: []*AttrReportGroup{&statsAttributes, &statsKubeAttributes, &statsCIDR, &statsGeoIP},
			Attributes: map[attr.Name]Default{
				attr.NetworkIoDirection:   true,
				attr.NetworkTCPResetCause: false,
			},
		},

		SpanMetricsLatencyLegacy.Section: spanMetricsAttributes,
		SpanMetricsCallsLegacy.Section:   spanMetricsAttributes,
		SpanMetricsDurationOTel.Section:  spanMetricsAttributes,
		SpanMetricsCallsOTel.Section:     spanMetricsAttributes,
		SpanMetricsRequestSize.Section:   spanMetricsAttributes,
		SpanMetricsResponseSize.Section:  spanMetricsAttributes,

		// service graph metrics don't yet implement attribute selection, and the
		// fixed span metric dimensions are not selectable, but their values can
		// still be filtered, so we list them here just to make the filter recognize them
		// TODO: when service graph metrics implement attribute selection, replace this section by proper metric names
		"---- temporary placeholder for span and service graph metrics ----": {
			Attributes: map[attr.Name]Default{
				attr.Client:               false,
				attr.ClientNamespace:      false,
				attr.Server:               false,
				attr.ServerNamespace:      false,
				attr.Source:               false,
				attr.ServiceName:          false,
				attr.ServiceInstanceID:    false,
				attr.ServiceNamespace:     false,
				attr.SpanKind:             false,
				attr.SpanName:             false,
				attr.StatusCode:           false,
				attr.TelemetrySDKLanguage: false,
			},
		},
	}

	addGPUDefinitions(defs, &appKubeAttributes)

	return defs
}

// addGPUDefinitions adds the GPU device metrics. Their process metrics carry
// the same Kubernetes attributes as the application metrics.
func addGPUDefinitions(defs map[Section]AttrReportGroup, kubeAttributes *AttrReportGroup) {
	// the attributes that the semantic conventions define for any hardware
	// component, and for a sensor or a fan of one
	hwComponent := NewAttrReportGroup(false, nil, map[attr.Name]Default{attr.HWID: true, attr.HWName: true, attr.HWType: true}, nil)
	sensor := NewAttrReportGroup(false, nil, map[attr.Name]Default{attr.HWID: true, attr.HWName: true}, nil)
	device := NewAttrReportGroup(false, nil, map[attr.Name]Default{
		attr.HWID: true, attr.HWName: true, attr.HWVendor: true, attr.HWModel: false, attr.HWDriverVersion: false,
	}, nil)
	process := NewAttrReportGroup(false, []*AttrReportGroup{&device, kubeAttributes}, map[attr.Name]Default{
		attr.ProcessPID: true, attr.ProcessExecutableName: true,
		attr.ServiceName: true, attr.ServiceNamespace: true, attr.ServiceInstanceID: false,
	}, nil)

	// kind is the attribute that tells apart the readings of one metric
	for section, m := range map[Section]struct {
		group *AttrReportGroup
		kind  attr.Name
	}{
		HWGPUUtilization.Section:                 {&device, attr.HWGPUTask},
		HWGPUMemoryUsage.Section:                 {&device, ""},
		HWGPUMemoryLimit.Section:                 {&device, ""},
		HWGPUMemoryUtilization.Section:           {&device, ""},
		HWGPUMemoryControllerUtilization.Section: {&device, ""},
		HWGPUSpeed.Section:                       {&device, attr.HWGPUClockDomain},
		HWPower.Section:                          {&hwComponent, ""},
		HWPowerLimit.Section:                     {&hwComponent, attr.HWLimitType},
		HWEnergy.Section:                         {&hwComponent, ""},
		HWFanSpeed.Section:                       {&sensor, ""},
		HWFanSpeedRatio.Section:                  {&sensor, ""},
		HWTemperature.Section:                    {&sensor, attr.HWSensorLocation},
		HWTemperatureLimit.Section:               {&sensor, attr.HWLimitType},
		HWErrors.Section:                         {&hwComponent, attr.ErrorType},
		HWStatus.Section:                         {&hwComponent, attr.HWState},
		HWGPUClockThrottled.Section:              {&device, attr.HWGPUClockThrottleReason},
		HWGPUMemoryRemappedRows.Section:          {&device, attr.ErrorType},
		HWGPUMemoryReserved.Section:              {&device, ""},
		HWGPUXidErrors.Section:                   {&device, attr.HWGPUXidCode},
		ProcessGPUMemoryUsage.Section:            {&process, ""},
		ProcessGPUUtilization.Section:            {&process, attr.HWGPUTask},
	} {
		attrs := map[attr.Name]Default{}
		if m.kind != "" {
			attrs[m.kind] = true
		}
		defs[section] = AttrReportGroup{SubGroups: []*AttrReportGroup{m.group}, Attributes: attrs}
	}
}

func copyDisabled(src AttrReportGroup) AttrReportGroup {
	dst := AttrReportGroup{
		Disabled:   src.Disabled,
		Attributes: map[attr.Name]Default{},
	}
	for k := range src.Attributes {
		dst.Attributes[k] = false
	}
	return dst
}

// filterOnlyAttributes keeps span attributes available to filters
// independently of metric reporting.
var filterOnlyAttributes = []attr.Name{attr.HTTPUrlPath}

// AllAttributeNames returns a set with all the names in the attributes database
// as returned by the getDefinitions function
func AllAttributeNames(
	extraDefinitionsProvider func(groups AttrGroups, extraGroupAttributes GroupAttributes) map[Section]AttrReportGroup,
	extraGroupAttributesCfg map[string][]attr.Name,
) map[attr.Name]struct{} {
	extraGroupAttributes := NewGroupAttributes(extraGroupAttributesCfg)
	names := map[attr.Name]struct{}{}
	// -1 to enable all the metric group flags
	for _, section := range getDefinitions(-1, extraGroupAttributes) {
		maps.Copy(names, section.All())
	}
	if extraDefinitionsProvider != nil {
		for _, section := range extraDefinitionsProvider(-1, extraGroupAttributes) {
			maps.Copy(names, section.All())
		}
	}
	for _, name := range filterOnlyAttributes {
		names[name] = struct{}{}
	}
	return names
}

// DBResponseErrorAttr returns a database response error attribute if the attribute is selected, nil otherwise.
// When the attribute is not selected, it is simply omitted — consistent with how other optional
// attributes (e.g. db.query.text) behave.
func DBResponseErrorAttr(optionalAttrs map[attr.Name]struct{}, description string) []attribute.KeyValue {
	if description == "" {
		return nil
	}
	if _, ok := optionalAttrs[attr.DBResponseError]; !ok {
		return nil
	}
	return []attribute.KeyValue{attribute.Key(attr.DBResponseError).String(description)}
}

// AppendUniqueNames returns base followed by extra, keeping only the first
// occurrence of each name, in order.
func AppendUniqueNames(base []attr.Name, extra []attr.Name) []attr.Name {
	seen := make(map[attr.Name]struct{}, len(base)+len(extra))
	out := make([]attr.Name, 0, len(base)+len(extra))
	for _, name := range append(base, extra...) {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}
