// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package request // import "go.opentelemetry.io/obi/pkg/appolly/app/request"

import (
	"strconv"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	obiconv "go.opentelemetry.io/obi/pkg/internal/semconv"
)

// spanOTELGetters returns the attributes.Getter function that returns the
// OTEL attribute.KeyValue of a given attribute name.
//
//nolint:cyclop
func spanOTELGetters(name attr.Name) (attributes.Getter[*Span, attribute.KeyValue], bool) {
	var getter attributes.Getter[*Span, attribute.KeyValue]
	switch name {
	case attr.ISO8583AuthOutcome:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeISO8583Client || s.Type == EventTypeISO8583Server {
				return name.OTEL().String(s.ISO8583Outcome.String())
			}
			return attribute.KeyValue{}
		}
	case attr.ISO8583Kind:
		getter = func(s *Span) attribute.KeyValue {
			switch s.Type {
			case EventTypeISO8583Client:
				return name.OTEL().String("client")
			case EventTypeISO8583Server:
				return name.OTEL().String("server")
			default:
				return attribute.KeyValue{}
			}
		}
	case attr.ISO8583MTI:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeISO8583Client || s.Type == EventTypeISO8583Server {
				return name.OTEL().String(s.Method)
			}
			return attribute.KeyValue{}
		}
	case attr.ISO8583DurationSource:
		getter = func(s *Span) attribute.KeyValue {
			if source := s.ISO8583DurationSource(); source != "" {
				return name.OTEL().String(source)
			}
			return attribute.KeyValue{}
		}
	case attr.Client:
		getter = func(s *Span) attribute.KeyValue { return ClientMetric(SpanPeer(s)) }
	case attr.ClientNamespace:
		getter = func(s *Span) attribute.KeyValue {
			if s.IsClientSpan() {
				return ClientNamespaceMetric(s.Service.UID.Namespace)
			}
			return ClientNamespaceMetric(s.OtherNamespace)
		}
	case attr.K8SClientNamespace:
		getter = func(s *Span) attribute.KeyValue {
			if s.IsClientSpan() {
				return K8SClientNamespaceMetric(s.Service.Metadata[attr.K8sNamespaceName])
			}
			return K8SClientNamespaceMetric(s.OtherK8SNamespace)
		}
	case attr.K8SClientCluster:
		getter = func(s *Span) attribute.KeyValue {
			if s.IsClientSpan() {
				return K8SClientClusterMetric(s.Service.Metadata[attr.K8sClusterName])
			}
			// OBI has only cluster level information at the moment. If we were able to
			// find the peer k8s.namespace.name, we use the same cluster, otherwise it's
			// left blank
			otherCluster := ""
			if s.OtherK8SNamespace != "" {
				otherCluster = s.Service.Metadata[attr.K8sClusterName]
			}
			return K8SClientClusterMetric(otherCluster)
		}
	case attr.HTTPRequestMethod:
		getter = func(s *Span) attribute.KeyValue {
			if !IsKnownHTTPMethod(s.Method) {
				return HTTPRequestMethod(HTTPMethodOther)
			}
			return HTTPRequestMethod(s.Method)
		}
	case attr.HTTPResponseStatusCode:
		getter = func(s *Span) attribute.KeyValue { return HTTPResponseStatusCode(s.Status) }
	case attr.HTTPRoute:
		getter = func(s *Span) attribute.KeyValue {
			if s.Route == "" {
				return attribute.KeyValue{}
			}
			return semconv.HTTPRoute(s.Route)
		}
	case attr.HTTPUrlTemplate:
		getter = func(s *Span) attribute.KeyValue {
			if s.Route == "" {
				return attribute.KeyValue{}
			}
			return semconv.URLTemplate(s.Route)
		}
	case attr.HTTPUrlPath:
		getter = func(s *Span) attribute.KeyValue { return HTTPUrlPath(s.Path) }
	case attr.HTTPURLScheme:
		getter = func(s *Span) attribute.KeyValue { return HTTPUrlScheme(HTTPScheme(s)) }
	case attr.NetworkProtocolVersion:
		getter = func(s *Span) attribute.KeyValue {
			if version := s.ProtoVersion.String(); version != "" {
				return semconv.NetworkProtocolVersion(version)
			}
			return attribute.KeyValue{}
		}
	case attr.ClientAddr:
		getter = func(s *Span) attribute.KeyValue { return ClientAddr(PeerAsClient(s)) }
	case attr.ServerAddr:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient {
				return ServerAddr(HTTPClientServerAddr(s))
			}
			if s.Type == EventTypeHTTP {
				host := HostWithoutPort(HostFromSchemeHost(s))

				if s.RequestAuthority != "" {
					host = HostWithoutPort(s.RequestAuthority)
				}

				if host != "" {
					return ServerAddr(host)
				}

				return attribute.KeyValue{}
			}
			return ServerAddr(HostAsServer(s))
		}
	case attr.ServerPort:
		getter = func(s *Span) attribute.KeyValue { return ServerPort(s.HostPort) }
	case attr.RPCMethod:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeSunRPCClient || s.Type == EventTypeSunRPCServer {
				if method := s.SunRPCMethodForExport(); method != "" {
					return semconv.RPCMethod(method)
				}
				return attribute.KeyValue{}
			}
			if s.SubType == HTTPSubtypeJSONRPC && s.JSONRPC != nil {
				return semconv.RPCMethod(s.JSONRPC.QualifiedMethod())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
				return semconv.RPCMethod(S3RPCMethod(s.AWS.S3.Method))
			}
			if s.Type == EventTypeGRPC || s.Type == EventTypeGRPCClient {
				method, _ := GRPCMethod(s)
				return semconv.RPCMethod(method)
			}
			return semconv.RPCMethod(s.Path)
		}
	case attr.RPCSystem:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeSunRPCClient || s.Type == EventTypeSunRPCServer {
				return RPCSystem(RPCSystemONCRPC)
			}
			if s.SubType == HTTPSubtypeJSONRPC {
				return semconv.RPCSystemNameJSONRPC
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 {
				return RPCSystem(RPCSystemAWSAPI)
			}
			return semconv.RPCSystemNameGRPC
		}
	case attr.OncRPCProgramName:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type != EventTypeSunRPCClient && s.Type != EventTypeSunRPCServer {
				return semconv.OncRPCProgramName("")
			}
			return semconv.OncRPCProgramName(s.Path)
		}
	case attr.OncRPCProcedureNumber:
		getter = func(s *Span) attribute.KeyValue {
			route := s.SunRPCProcedureRouteForExport()
			if route == "" {
				return attribute.KeyValue{}
			}
			proc, err := strconv.Atoi(route)
			if err != nil {
				return attribute.KeyValue{}
			}
			return semconv.OncRPCProcedureNumber(proc)
		}
	case attr.OncRPCProcedureName:
		getter = func(s *Span) attribute.KeyValue {
			return semconv.OncRPCProcedureName(s.SunRPCProcedureNameForExport())
		}
	case attr.OncRPCVersion:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type != EventTypeSunRPCClient && s.Type != EventTypeSunRPCServer {
				return semconv.OncRPCVersion(0)
			}
			return semconv.OncRPCVersion(s.SubType)
		}
	case attr.Server:
		getter = func(s *Span) attribute.KeyValue { return ServerMetric(SpanHost(s)) }
	case attr.ServerNamespace:
		getter = func(s *Span) attribute.KeyValue {
			if s.IsClientSpan() {
				return ServerNamespaceMetric(s.OtherNamespace)
			}
			return ServerNamespaceMetric(s.Service.UID.Namespace)
		}
	case attr.K8SServerNamespace:
		getter = func(s *Span) attribute.KeyValue {
			if s.IsClientSpan() {
				return K8SServerNamespaceMetric(s.OtherK8SNamespace)
			}
			return K8SServerNamespaceMetric(s.Service.Metadata[attr.K8sNamespaceName])
		}
	case attr.K8SServerCluster:
		getter = func(s *Span) attribute.KeyValue {
			if s.IsClientSpan() {
				// OBI has only cluster level information at the moment. If we were able to
				// find the peer k8s.namespace.name, we use the same cluster, otherwise it's
				// left blank
				otherCluster := ""
				if s.OtherK8SNamespace != "" {
					otherCluster = s.Service.Metadata[attr.K8sClusterName]
				}
				return K8SServerClusterMetric(otherCluster)
			}
			return K8SServerClusterMetric(s.Service.Metadata[attr.K8sClusterName])
		}
	case attr.ServiceInstanceID:
		getter = func(s *Span) attribute.KeyValue { return semconv.ServiceInstanceID(s.Service.UID.Instance) }
	case attr.ServiceName:
		getter = func(s *Span) attribute.KeyValue { return semconv.ServiceName(s.Service.UID.Name) }
	case attr.ServiceNamespace:
		getter = func(s *Span) attribute.KeyValue { return semconv.ServiceNamespace(s.Service.UID.Namespace) }
	case attr.SpanKind:
		getter = func(s *Span) attribute.KeyValue { return SpanKindMetric(s.ServiceGraphKind()) }
	case attr.SpanName:
		getter = func(s *Span) attribute.KeyValue { return SpanNameMetric(s.TraceName()) }
	case attr.Source:
		getter = func(_ *Span) attribute.KeyValue { return SourceMetric(attr.VendorPrefix) }
	case attr.TelemetrySDKLanguage:
		getter = func(s *Span) attribute.KeyValue {
			return semconv.TelemetrySDKLanguageKey.String(s.Service.SDKLanguage.String())
		}
	case attr.StatusCode:
		getter = func(s *Span) attribute.KeyValue { return StatusCodeMetric(SpanStatusCode(s)) }
	case attr.DBOperation:
		getter = func(span *Span) attribute.KeyValue { return DBOperationName(span.Method) }
	case attr.DBSystemName:
		getter = func(span *Span) attribute.KeyValue {
			if name := dbSystemNameForSpan(span); name != "" {
				return DBSystemName(name)
			}
			return attribute.KeyValue{}
		}
	case attr.DBNamespace:
		getter = func(span *Span) attribute.KeyValue {
			// db.namespace is Conditionally Required "if available": omit it
			// instead of emitting an empty value
			if span.DBNamespace == "" {
				return attribute.KeyValue{}
			}
			return DBNamespace(span.DBNamespace)
		}
	case attr.DBResponseStatusCode:
		getter = func(span *Span) attribute.KeyValue {
			// db.response.status_code is Conditionally Required "if the
			// operation failed and status code is available": omit it when no
			// code was captured (for Elasticsearch semconv defines it as the
			// HTTP response code, reported also on success)
			if code := dbResponseStatusCode(span); code != "" {
				return DBResponseStatusCode(code)
			}
			return attribute.KeyValue{}
		}
	case attr.ErrorType:
		getter = func(span *Span) attribute.KeyValue {
			if errType := SpanErrorType(span); errType != "" {
				return ErrorType(errType)
			}
			// error.type only applies to failed requests: return an invalid
			// KeyValue so the attribute is omitted instead of emitted empty.
			return attribute.KeyValue{}
		}
	case attr.MessagingSystem:
		getter = func(span *Span) attribute.KeyValue {
			switch span.Type {
			case EventTypeKafkaClient, EventTypeKafkaServer:
				return attr.MessagingSystem.OTEL().String(obiconv.MessagingSystemKafka)
			case EventTypeMQTTClient, EventTypeMQTTServer:
				return attr.MessagingSystem.OTEL().String("mqtt")
			case EventTypeNATSClient, EventTypeNATSServer:
				return attr.MessagingSystem.OTEL().String("nats")
			case EventTypeAMQPClient:
				return attr.MessagingSystem.OTEL().String("amqp")
			}
			if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSQS && span.AWS != nil {
				return attr.MessagingSystem.OTEL().String(obiconv.MessagingSystemAWSSQS)
			}
			if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSNS && span.AWS != nil {
				return attr.MessagingSystem.OTEL().String(obiconv.MessagingSystemAWSSNS)
			}
			return attribute.KeyValue{}
		}
	case attr.MessagingDestination:
		getter = func(span *Span) attribute.KeyValue {
			destination := messagingDestination(span)
			if destination == "" {
				// a span that named no destination omits the attribute rather than emitting it empty
				return attribute.KeyValue{}
			}
			return semconv.MessagingDestinationName(destination)
		}
	case attr.MessagingOpName:
		getter = func(span *Span) attribute.KeyValue {
			switch {
			case span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSQS && span.AWS != nil:
				return MessagingOperationName(span.AWS.SQS.OperationName)
			case span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSNS && span.AWS != nil:
				return MessagingOperationName(span.AWS.SNS.OperationName)
			case span.Type == EventTypeKafkaClient || span.Type == EventTypeKafkaServer ||
				span.Type == EventTypeMQTTClient || span.Type == EventTypeMQTTServer ||
				span.Type == EventTypeNATSClient || span.Type == EventTypeNATSServer ||
				span.Type == EventTypeAMQPClient:
				return MessagingOperationName(span.Method)
			default:
				return MessagingOperationName("")
			}
		}
	case attr.MessagingOpType:
		getter = func(span *Span) attribute.KeyValue {
			opType := ""
			switch span.Type {
			case EventTypeKafkaClient, EventTypeKafkaServer,
				EventTypeMQTTClient, EventTypeMQTTServer,
				EventTypeNATSClient, EventTypeNATSServer,
				EventTypeAMQPClient:
				opType = MessagingOperationTypeOf(span.Method)
			}
			if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSQS && span.AWS != nil {
				opType = span.AWS.SQS.OperationType
			}
			if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSNS && span.AWS != nil {
				opType = span.AWS.SNS.OperationType
			}
			if opType == "" {
				// messaging.operation.type is a semconv enum: omit the
				// attribute rather than emitting an empty (invalid) variant.
				return attribute.KeyValue{}
			}
			return MessagingOperationType(opType)
		}
	case attr.MessagingMessageID:
		getter = func(span *Span) attribute.KeyValue {
			if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSQS && span.AWS != nil {
				return MessagingMessageID(span.AWS.SQS.MessageID)
			}
			if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeAWSSNS && span.AWS != nil {
				return MessagingMessageID(span.AWS.SNS.MessageID)
			}
			return MessagingMessageID("")
		}
	case attr.MessagingConsumerGroup:
		getter = func(span *Span) attribute.KeyValue {
			if mi := span.MessagingInfo; mi != nil && mi.ConsumerGroup != "" {
				return MessagingConsumerGroupName(mi.ConsumerGroup)
			}
			// only consumers of a group have one: omit rather than emit empty
			return attribute.KeyValue{}
		}
	case attr.MessagingSubscription:
		getter = func(span *Span) attribute.KeyValue {
			if mi := span.MessagingInfo; mi != nil && mi.SubscriptionName != "" {
				return semconv.MessagingDestinationSubscriptionName(mi.SubscriptionName)
			}
			return attribute.KeyValue{}
		}
	case attr.CudaMemcpyKind:
		getter = func(span *Span) attribute.KeyValue { return CudaMemcpy(span.SubType) }
	case attr.CudaDeviceIndex:
		getter = func(span *Span) attribute.KeyValue {
			if !span.CudaDeviceKnown {
				// The calling thread's current device was never observed; omit the
				// attribute rather than defaulting to 0.
				return attribute.KeyValue{}
			}
			return CudaDeviceIndex(span.CudaDeviceIndex)
		}
	case attr.CudaDeviceUUID:
		getter = func(span *Span) attribute.KeyValue {
			if span.CudaDeviceUUID == "" {
				// The identity of the device was never observed: omit the
				// attribute rather than emitting an empty value.
				return attribute.KeyValue{}
			}
			return CudaDeviceUUID(span.CudaDeviceUUID)
		}
	case attr.CudaDeviceModel:
		getter = func(span *Span) attribute.KeyValue {
			if span.CudaDeviceModel == "" {
				return attribute.KeyValue{}
			}
			return CudaDeviceModel(span.CudaDeviceModel)
		}
	case attr.Job:
		getter = func(span *Span) attribute.KeyValue { return Job(span.Service.Job()) }
	case attr.Instance:
		getter = func(span *Span) attribute.KeyValue { return Instance(span.Service.UID.Instance) }
	case attr.GraphQLDocument:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTP && s.SubType == HTTPSubtypeGraphQL && s.GraphQL != nil {
				return semconv.GraphQLDocument(s.GraphQL.Document)
			}
			return semconv.GraphQLDocument("")
		}
	case attr.GraphQLOperationName:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTP && s.SubType == HTTPSubtypeGraphQL && s.GraphQL != nil {
				return semconv.GraphQLOperationName(s.GraphQL.OperationName)
			}
			return semconv.GraphQLOperationName("")
		}
	case attr.GraphQLOperationType:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTP && s.SubType == HTTPSubtypeGraphQL && s.GraphQL != nil {
				return GraphqlOperationType(s.GraphQL.OperationType)
			}
			return GraphqlOperationType("")
		}
	case attr.ElasticsearchNodeName:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeElasticsearch && s.Elasticsearch != nil {
				return ElasticsearchNodeName(s.Elasticsearch.NodeName)
			}
			return ElasticsearchNodeName("")
		}
	case attr.DBCollectionName:
		getter = func(s *Span) attribute.KeyValue {
			if collection := dbCollectionName(s); collection != "" {
				return DBCollectionName(collection)
			}
			return attribute.KeyValue{}
		}
	case attr.DBQueryText:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type != EventTypeHTTPClient {
				return DBQueryText("")
			}
			switch s.SubType {
			case HTTPSubtypeElasticsearch:
				if s.Elasticsearch != nil {
					return DBQueryText(s.Elasticsearch.DBQueryText)
				}
			case HTTPSubtypeSQLPP:
				return DBQueryText(s.Statement)
			}
			return DBQueryText("")
		}
	case attr.AWSRequestID:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
				return AWSRequestID(s.AWS.S3.Meta.RequestID)
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSQS && s.AWS != nil {
				return AWSRequestID(s.AWS.SQS.Meta.RequestID)
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSNS && s.AWS != nil {
				return AWSRequestID(s.AWS.SNS.Meta.RequestID)
			}
			return AWSRequestID("")
		}
	case attr.AWSExtendedRequestID:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
				return AWSExtendedRequestID(s.AWS.S3.Meta.ExtendedRequestID)
			}
			return AWSExtendedRequestID("")
		}
	case attr.AWSS3Bucket:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
				return AWSS3Bucket(s.AWS.S3.Bucket)
			}
			return AWSS3Bucket("")
		}
	case attr.AWSS3Key:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
				return AWSS3Key(s.AWS.S3.Key)
			}
			return AWSS3Key("")
		}
	case attr.AWSSQSQueueURL:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSQS && s.AWS != nil {
				return AWSSQSQueueURL(s.AWS.SQS.QueueURL)
			}
			return AWSSQSQueueURL("")
		}
	case attr.AWSSNSTopicARN:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSNS && s.AWS != nil && s.AWS.SNS.TopicARN != "" {
				return semconv.AWSSNSTopicARN(s.AWS.SNS.TopicARN)
			}
			return attribute.KeyValue{}
		}
	case attr.MessagingBatchCount:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSNS && s.AWS != nil &&
				s.AWS.SNS.OperationName == "PublishBatch" && s.AWS.SNS.BatchCount > 0 {
				return semconv.MessagingBatchMessageCount(s.AWS.SNS.BatchCount)
			}
			return attribute.KeyValue{}
		}
	case attr.CloudRegion:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
				return CloudRegion(s.AWS.S3.Meta.Region)
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSQS && s.AWS != nil {
				return CloudRegion(s.AWS.SQS.Meta.Region)
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSNS && s.AWS != nil {
				return CloudRegion(s.AWS.SNS.Meta.Region)
			}
			return CloudRegion("")
		}
	case attr.DNSQuestionName:
		getter = func(span *Span) attribute.KeyValue { return DNSQuestionName(span.Path) }
	case attr.GenAIInput:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAI && s.GenAI != nil && s.GenAI.OpenAI != nil {
				return attr.GenAIInput.OTEL().String(s.GenAI.OpenAI.Request.GetInput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAnthropic && s.GenAI != nil && s.GenAI.Anthropic != nil {
				return attr.GenAIInput.OTEL().String(NormalizeAnthropicInput(s.GenAI.Anthropic.Input.Messages))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeGemini && s.GenAI != nil && s.GenAI.Gemini != nil {
				return attr.GenAIInput.OTEL().String(s.GenAI.Gemini.GetInput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeQwen && s.GenAI != nil && s.GenAI.Qwen != nil {
				return attr.GenAIInput.OTEL().String(s.GenAI.Qwen.Request.GetInput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSBedrock && s.GenAI != nil && s.GenAI.Bedrock != nil {
				return attr.GenAIInput.OTEL().String(s.GenAI.Bedrock.GetInput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAICompatible && s.GenAI != nil && s.GenAI.OpenAICompatible != nil {
				return attr.GenAIInput.OTEL().String(s.GenAI.OpenAICompatible.Request.GetInput())
			}
			return attr.GenAIInput.OTEL().String("")
		}
	case attr.GenAIOutput:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAI && s.GenAI != nil && s.GenAI.OpenAI != nil {
				if s.GenAI.OpenAI.OperationName == EmbeddingOperationName {
					return attr.GenAIOutput.OTEL().String("")
				}
				return attr.GenAIOutput.OTEL().String(s.GenAI.OpenAI.GetOutput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAnthropic && s.GenAI != nil && s.GenAI.Anthropic != nil {
				return attr.GenAIOutput.OTEL().String(NormalizeAnthropicOutput(&s.GenAI.Anthropic.Output))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeGemini && s.GenAI != nil && s.GenAI.Gemini != nil {
				return attr.GenAIOutput.OTEL().String(s.GenAI.Gemini.GetOutput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeQwen && s.GenAI != nil && s.GenAI.Qwen != nil {
				if s.GenAI.Qwen.OperationName == EmbeddingOperationName {
					return attr.GenAIOutput.OTEL().String("")
				}
				return attr.GenAIOutput.OTEL().String(s.GenAI.Qwen.GetOutput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAICompatible && s.GenAI != nil && s.GenAI.OpenAICompatible != nil {
				if s.GenAI.OpenAICompatible.OperationName == EmbeddingOperationName {
					return attr.GenAIOutput.OTEL().String("")
				}
				return attr.GenAIOutput.OTEL().String(s.GenAI.OpenAICompatible.GetOutput())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSBedrock && s.GenAI != nil && s.GenAI.Bedrock != nil {
				if len(s.GenAI.Bedrock.Output.Content) > 0 {
					return attr.GenAIOutput.OTEL().String(NormalizeBedrockOutput(&s.GenAI.Bedrock.Output))
				}
				return attr.GenAIOutput.OTEL().String(s.GenAI.Bedrock.GetOutput())
			}
			return attr.GenAIOutput.OTEL().String("")
		}
	case attr.GenAIInstructions:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAI && s.GenAI != nil && s.GenAI.OpenAI != nil {
				return attr.GenAIInstructions.OTEL().String(NormalizeSystemInstructions(s.GenAI.OpenAI.Request.Instructions))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAnthropic && s.GenAI != nil && s.GenAI.Anthropic != nil {
				return attr.GenAIInstructions.OTEL().String(NormalizeSystemInstructions(s.GenAI.Anthropic.Input.System))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeGemini && s.GenAI != nil && s.GenAI.Gemini != nil {
				return attr.GenAIInstructions.OTEL().String(s.GenAI.Gemini.GetSystemInstruction())
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeQwen && s.GenAI != nil && s.GenAI.Qwen != nil {
				return attr.GenAIInstructions.OTEL().String(NormalizeSystemInstructions(s.GenAI.Qwen.Request.Instructions))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAICompatible && s.GenAI != nil && s.GenAI.OpenAICompatible != nil {
				return attr.GenAIInstructions.OTEL().String(NormalizeSystemInstructions(s.GenAI.OpenAICompatible.Request.Instructions))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSBedrock && s.GenAI != nil && s.GenAI.Bedrock != nil {
				return attr.GenAIInstructions.OTEL().String(s.GenAI.Bedrock.GetSystemInstruction())
			}
			return attr.GenAIInstructions.OTEL().String("")
		}
	case attr.GenAITools:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAI && s.GenAI != nil && s.GenAI.OpenAI != nil {
				return attr.GenAITools.OTEL().String(NormalizeToolDefinitions(s.GenAI.OpenAI.Request.Tools))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAnthropic && s.GenAI != nil && s.GenAI.Anthropic != nil {
				return attr.GenAITools.OTEL().String(NormalizeToolDefinitions(s.GenAI.Anthropic.Input.Tools))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeGemini && s.GenAI != nil && s.GenAI.Gemini != nil {
				return attr.GenAITools.OTEL().String(NormalizeToolDefinitions(s.GenAI.Gemini.Input.Tools))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeQwen && s.GenAI != nil && s.GenAI.Qwen != nil {
				return attr.GenAITools.OTEL().String(NormalizeToolDefinitions(s.GenAI.Qwen.Request.Tools))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeOpenAICompatible && s.GenAI != nil && s.GenAI.OpenAICompatible != nil {
				return attr.GenAITools.OTEL().String(NormalizeToolDefinitions(s.GenAI.OpenAICompatible.Request.Tools))
			}
			if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSBedrock && s.GenAI != nil && s.GenAI.Bedrock != nil {
				return attr.GenAITools.OTEL().String(NormalizeToolDefinitions(s.GenAI.Bedrock.Input.Tools))
			}
			return attr.GenAITools.OTEL().String("")
		}
	case attr.GenAIOperationName:
		getter = func(s *Span) attribute.KeyValue {
			if op := s.GenAIOperationName(); op != "" {
				return attr.GenAIOperationName.OTEL().String(op)
			}

			if s.GenAI == nil {
				return attribute.KeyValue{}
			}

			return attr.GenAIOperationName.OTEL().String(OtherOperationName)
		}
	case attr.GenAIProviderName:
		getter = func(s *Span) attribute.KeyValue {
			if provider := s.GenAIProviderName(); provider != "" {
				return attr.GenAIProviderName.OTEL().String(provider)
			}
			// gen_ai.provider.name is a semconv enum: omit the attribute
			// rather than emitting an empty (invalid) variant.
			return attribute.KeyValue{}
		}
	case attr.GenAITokenTypeInput:
		getter = func(_ *Span) attribute.KeyValue {
			return attr.GenAITokenTypeInput.OTEL().String("input")
		}
	case attr.GenAITokenTypeOutput:
		getter = func(_ *Span) attribute.KeyValue {
			return attr.GenAITokenTypeInput.OTEL().String("output")
		}
	case attr.GenAIRequestModel:
		getter = func(s *Span) attribute.KeyValue {
			if model := s.GenAIRequestModel(); model != "" {
				return attr.GenAIRequestModel.OTEL().String(model)
			}
			return attribute.KeyValue{}
		}
	case attr.GenAIResponseModel:
		getter = func(s *Span) attribute.KeyValue {
			return attr.GenAIResponseModel.OTEL().String(s.GenAIResponseModel())
		}
	case attr.JSONRPCProtocolVersion:
		getter = func(s *Span) attribute.KeyValue {
			if s.SubType == HTTPSubtypeJSONRPC && s.JSONRPC != nil {
				return attribute.String(string(attr.JSONRPCProtocolVersion), s.JSONRPC.Version)
			}
			return attribute.String(string(attr.JSONRPCProtocolVersion), "")
		}
	case attr.JSONRPCRequestID:
		getter = func(s *Span) attribute.KeyValue {
			if s.SubType == HTTPSubtypeJSONRPC && s.JSONRPC != nil {
				return attribute.String(string(attr.JSONRPCRequestID), s.JSONRPC.RequestID)
			}
			return attribute.String(string(attr.JSONRPCRequestID), "")
		}
	case attr.MCPMethodName:
		getter = func(s *Span) attribute.KeyValue {
			if mcp := s.MCP(); mcp != nil && mcp.Method != "" {
				return attribute.String(string(attr.MCPMethodName), mcp.Method)
			}
			return attribute.KeyValue{}
		}
	case attr.MCPProtocolVersion:
		getter = func(s *Span) attribute.KeyValue {
			if mcp := s.MCP(); mcp != nil && mcp.ProtocolVer != "" {
				return attribute.String(string(attr.MCPProtocolVersion), mcp.ProtocolVer)
			}
			return attribute.KeyValue{}
		}
	case attr.MCPResourceURI:
		getter = func(s *Span) attribute.KeyValue {
			if mcp := s.MCP(); mcp != nil && mcp.ResourceURI != "" {
				return attribute.String(string(attr.MCPResourceURI), mcp.ResourceURI)
			}
			return attribute.KeyValue{}
		}
	case attr.GenAIToolName:
		getter = func(s *Span) attribute.KeyValue {
			if mcp := s.MCP(); mcp != nil && mcp.ToolName != "" {
				return attribute.String(string(attr.GenAIToolName), mcp.ToolName)
			}
			return attribute.KeyValue{}
		}
	case attr.GenAIPromptName:
		getter = func(s *Span) attribute.KeyValue {
			if mcp := s.MCP(); mcp != nil && mcp.PromptName != "" {
				return attribute.String(string(attr.GenAIPromptName), mcp.PromptName)
			}
			return attribute.KeyValue{}
		}
	case attr.RPCResponseStatusCode:
		getter = func(s *Span) attribute.KeyValue {
			if s.Type == EventTypeSunRPCClient || s.Type == EventTypeSunRPCServer {
				if s.ResponseObservation != ResponseParsed {
					return attribute.KeyValue{}
				}
				return attr.RPCResponseStatusCode.OTEL().String(SunRPCResponseStatusCode(s.Status))
			}
			if mcp := s.MCP(); mcp != nil && mcp.ErrorCode != 0 {
				return attr.RPCResponseStatusCode.OTEL().String(strconv.Itoa(mcp.ErrorCode))
			}
			if s.Type == EventTypeGRPC || s.Type == EventTypeGRPCClient {
				// GRPCStatusCodeString returns "" for statuses outside the
				// gRPC enum (e.g. an HTTP code that leaked through protocol
				// detection): omit the attribute instead of inventing a value.
				if code := GRPCStatusCodeString(s.Status); code != "" {
					return attr.RPCResponseStatusCode.OTEL().String(code)
				}
				return attribute.KeyValue{}
			}
			if s.SubType == HTTPSubtypeJSONRPC && s.JSONRPC != nil && s.JSONRPC.ErrorCode != 0 {
				return attr.RPCResponseStatusCode.OTEL().String(strconv.Itoa(s.JSONRPC.ErrorCode))
			}
			// No status to report: omit the attribute instead of emitting "".
			return attribute.KeyValue{}
		}
	}
	// default: unlike the Prometheus getters, we don't check here for service name nor k8s metadata
	// because they are already attributes of the Resource instead of the attributes.
	return getter, getter != nil
}

// spanPromGetters returns the attributes.Getter function that returns the
// Prometheus string value of a given attribute name.
//
//nolint:cyclop
func spanPromGetters(attrName attr.Name) attributes.Getter[*Span, string] {
	if attrName == attr.OncRPCProcedureNumber {
		return func(s *Span) string { return s.SunRPCProcedureRouteForExport() }
	}
	if otelGetter, ok := spanOTELGetters(attrName); ok {
		return func(span *Span) string {
			// OTEL getters return an invalid (zero) KeyValue to signal
			// "omit this attribute". Prometheus label sets are fixed, so
			// map omission to the empty string rather than Value.Emit()'s
			// "unknown" placeholder for invalid values.
			if kv := otelGetter(span); kv.Valid() {
				return kv.Value.Emit()
			}
			return ""
		}
	}
	// unlike the OTEL getters, when the attribute is not found, we need to look for it
	// in the metadata section
	return func(s *Span) string { return s.Service.Metadata[attrName] }
}

func messagingDestination(span *Span) string {
	switch span.Type {
	case EventTypeKafkaClient, EventTypeKafkaServer,
		EventTypeMQTTClient, EventTypeMQTTServer,
		EventTypeNATSClient, EventTypeNATSServer,
		EventTypeAMQPClient:
		return span.Path
	case EventTypeHTTPClient:
		if span.AWS == nil {
			return ""
		}
		switch span.SubType {
		case HTTPSubtypeAWSSQS:
			return span.AWS.SQS.Destination
		case HTTPSubtypeAWSSNS:
			return span.AWS.SNS.Destination
		}
	}
	return ""
}

func dbResponseStatusCode(span *Span) string {
	// semconv defines db.response.status_code for Elasticsearch as the HTTP
	// response code, reported whenever a response was received
	if span.Type == EventTypeHTTPClient && span.SubType == HTTPSubtypeElasticsearch {
		if span.Status != 0 {
			return strconv.Itoa(span.Status)
		}
		return ""
	}
	if span.DBError.ErrorCode != "" {
		return span.DBError.ErrorCode
	}
	if span.Status == 1 && span.SQLError != nil {
		return span.SQLError.ResponseStatusCode()
	}
	return ""
}

func dbCollectionName(span *Span) string {
	switch span.Type {
	case EventTypeHTTPClient:
		if span.SubType == HTTPSubtypeElasticsearch && span.Elasticsearch != nil {
			return span.Elasticsearch.DBCollectionName
		}
		if span.SubType == HTTPSubtypeSQLPP {
			return span.Route
		}
	case EventTypeSQLClient, EventTypeSQLServer, EventTypeMongoClient, EventTypeCouchbaseClient, EventTypeAerospikeClient, EventTypeAerospikeServer:
		return span.Path
	}
	return ""
}

func dbSystemNameForSpan(span *Span) string {
	switch span.Type {
	case EventTypeSQLClient, EventTypeSQLServer:
		return span.DBSystemName().Value.AsString()
	case EventTypeRedisClient, EventTypeRedisServer:
		return semconv.DBSystemNameRedis.Value.AsString()
	case EventTypeMemcachedClient, EventTypeMemcachedServer:
		return semconv.DBSystemNameMemcached.Value.AsString()
	case EventTypeMongoClient:
		return semconv.DBSystemNameMongoDB.Value.AsString()
	case EventTypeCouchbaseClient:
		return semconv.DBSystemNameCouchbase.Value.AsString()
	case EventTypeAerospikeClient, EventTypeAerospikeServer:
		return "aerospike"
	case EventTypeHTTPClient:
		if span.SubType == HTTPSubtypeElasticsearch && span.Elasticsearch != nil {
			return span.Elasticsearch.DBSystemName
		}
		if span.SubType == HTTPSubtypeSQLPP && span.DBSystem != "" {
			return span.DBSystem
		}
	}
	return ""
}
