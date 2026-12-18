// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package request // import "go.opentelemetry.io/obi/pkg/appolly/app/request"

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	grpc_codes "google.golang.org/grpc/codes"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/ebpf/common/dnsparser"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	obiconv "go.opentelemetry.io/obi/pkg/internal/semconv"
)

type EventType uint8

// The following consts need to coincide with some C identifiers:
// k_event_type_http_request, k_event_type_grpc_request, k_event_type_http_client,
// k_event_type_grpc_client, k_event_type_sql_client
const (
	// EventTypeProcessAlive is an internal signal. It will be ignored by the metrics exporters.
	EventTypeProcessAlive EventType = iota
	EventTypeHTTP
	EventTypeGRPC
	EventTypeHTTPClient
	EventTypeGRPCClient
	EventTypeSQLClient
	EventTypeRedisClient
	EventTypeKafkaClient
	EventTypeMQTTClient
	EventTypeRedisServer
	EventTypeKafkaServer
	EventTypeMQTTServer
	EventTypeMongoClient
	EventTypeManualSpan
	EventTypeGPUCudaKernelLaunch
	EventTypeGPUCudaGraphLaunch
	EventTypeGPUCudaMalloc
	EventTypeGPUCudaMemcpy
	EventTypeGPUCudaFree
	EventTypeGPUCudaMemset
	EventTypeGPUCudaStreamCreate
	EventTypeGPUCudaStreamDestroy
	EventTypeGPUCudaEventRecord
	EventTypeGPUCudaEventSynchronize
	EventTypeGPUCudaStreamSynchronize
	EventTypeGPUCudaDeviceSynchronize
	EventTypeGPUCudaHostRegister
	EventTypeFailedConnect
	EventTypeDNS
	EventTypeCouchbaseClient
	EventTypeMemcachedClient
	EventTypeMemcachedServer
	EventTypeSQLServer
	EventTypeNATSClient
	EventTypeNATSServer
	EventTypeAMQPClient
	EventTypeSunRPCClient
	EventTypeSunRPCServer
	EventTypeAerospikeClient
	EventTypeAerospikeServer
	EventTypeISO8583Client
	EventTypeISO8583Server
)

const (
	envOTLPProtocol        = "OTEL_EXPORTER_OTLP_PROTOCOL"
	envOTLPTracesProtocol  = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"
	envOTLPMetricsProtocol = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL"
	envOTLPEndpoint        = "OTEL_EXPORTER_OTLP_ENDPOINT"
	envOTLPTracesEndpoint  = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	envOTLPMetricsEndpoint = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
	otlpGrpcProtocol       = "grpc"
)

const (
	metricsDetectPattern     = "/v1/metrics"
	grpcMetricsDetectPattern = "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
	tracesDetectPattern      = "/v1/traces"
	grpcTracesDetectPattern  = "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
)

const (
	SchemeHostSeparator = ";"
)

type SQLKind uint8

const (
	DBGeneric SQLKind = iota
	DBPostgres
	DBMySQL
	DBMSSQL
)

const (
	HTTPSubtypeNone             = 0  // http
	HTTPSubtypeGraphQL          = 1  // http + graphql
	HTTPSubtypeElasticsearch    = 2  // http + elasticsearch
	HTTPSubtypeAWSS3            = 3  // http + aws s3
	HTTPSubtypeAWSSQS           = 4  // http + aws sqs
	HTTPSubtypeSQLPP            = 5  // http + sql++ (couchbase, etc.)
	HTTPSubtypeOpenAI           = 6  // http + OpenAI
	HTTPSubtypeAnthropic        = 7  // http + Anthropic
	HTTPSubtypeGemini           = 8  // http + Google AI Studio (Gemini)
	HTTPSubtypeJSONRPC          = 9  // http + JSON-RPC
	HTTPSubtypeAWSBedrock       = 10 // http + AWS Bedrock
	HTTPSubtypeQwen             = 11 // http + Qwen (DashScope)
	HTTPSubtypeMCP              = 12 // http + Model Context Protocol
	HTTPSubtypeEmbedding        = 13 // http + generic embedding provider (Voyage, Cohere, Jina)
	HTTPSubtypeRerank           = 14 // http + Rerank (Cohere, Jina, Voyage, etc.)
	HTTPSubtypeRetrieval        = 15 // http + vector retrieval (Pinecone, Qdrant, Milvus, Chroma, Weaviate, etc.)
	HTTPSubtypeOpenAICompatible = 16 // http + OpenAI-compatible API (custom provider)
	HTTPSubtypeOllama           = 17 // http + Ollama native API
	HTTPSubtypeAWSSNS           = 18 // http + aws sns
	HTTPSubtypeCohere           = 19 // http + Cohere native chat API
)

// IsGenAISubtype reports whether a subtype is recorded on the GenAI client
// metrics. MCP is deliberately absent: it is a tool and resource protocol
// rather than a model provider, so it has no `gen_ai.provider.name` to report,
// and semantic conventions give it its own `mcp.client.*` / `mcp.server.*`
// metrics. Its spans still carry the GenAI attributes it does define.
func IsGenAISubtype(subtype int) bool {
	return subtype == HTTPSubtypeOpenAI ||
		subtype == HTTPSubtypeAnthropic ||
		subtype == HTTPSubtypeGemini ||
		subtype == HTTPSubtypeQwen ||
		subtype == HTTPSubtypeAWSBedrock ||
		subtype == HTTPSubtypeEmbedding ||
		subtype == HTTPSubtypeRerank ||
		subtype == HTTPSubtypeRetrieval ||
		subtype == HTTPSubtypeOpenAICompatible ||
		subtype == HTTPSubtypeOllama ||
		subtype == HTTPSubtypeCohere
}

//nolint:cyclop
func (t EventType) String() string {
	switch t {
	case EventTypeISO8583Client:
		return "ISO8583Client"
	case EventTypeISO8583Server:
		return "ISO8583Server"
	case EventTypeProcessAlive:
		return "ProcessAlive"
	case EventTypeHTTP:
		return "HTTP"
	case EventTypeGRPC:
		return "GRPC"
	case EventTypeHTTPClient:
		return "HTTPClient"
	case EventTypeGRPCClient:
		return "GRPCClient"
	case EventTypeSQLClient:
		return "SQLClient"
	case EventTypeSQLServer:
		return "SQLServer"
	case EventTypeRedisClient:
		return "RedisClient"
	case EventTypeKafkaClient:
		return "KafkaClient"
	case EventTypeMQTTClient:
		return "MQTTClient"
	case EventTypeNATSClient:
		return "NATSClient"
	case EventTypeAMQPClient:
		return "AMQPClient"
	case EventTypeSunRPCClient:
		return "SunRPCClient"
	case EventTypeSunRPCServer:
		return "SunRPCServer"
	case EventTypeRedisServer:
		return "RedisServer"
	case EventTypeKafkaServer:
		return "KafkaServer"
	case EventTypeMQTTServer:
		return "MQTTServer"
	case EventTypeNATSServer:
		return "NATSServer"
	case EventTypeGPUCudaKernelLaunch:
		return "CUDALaunchKernel"
	case EventTypeGPUCudaGraphLaunch:
		return "CUDALaunchGraph"
	case EventTypeGPUCudaMalloc:
		return "CUDAMalloc"
	case EventTypeGPUCudaMemcpy:
		return "CUDAMemcpy"
	case EventTypeGPUCudaFree:
		return "CUDAFree"
	case EventTypeGPUCudaMemset:
		return "CUDAMemset"
	case EventTypeGPUCudaStreamCreate:
		return "CUDAStreamCreate"
	case EventTypeGPUCudaStreamDestroy:
		return "CUDAStreamDestroy"
	case EventTypeGPUCudaEventRecord:
		return "CUDAEventRecord"
	case EventTypeGPUCudaEventSynchronize:
		return "CUDAEventSynchronize"
	case EventTypeGPUCudaStreamSynchronize:
		return "CUDAStreamSynchronize"
	case EventTypeGPUCudaDeviceSynchronize:
		return "CUDADeviceSynchronize"
	case EventTypeGPUCudaHostRegister:
		return "CUDAHostRegister"
	case EventTypeMongoClient:
		return "MongoClient"
	case EventTypeManualSpan:
		return "CUSTOM"
	case EventTypeFailedConnect:
		return "CONNECTION ERR"
	case EventTypeDNS:
		return "DNS"
	case EventTypeCouchbaseClient:
		return "CouchbaseClient"
	case EventTypeMemcachedClient:
		return "MemcachedClient"
	case EventTypeMemcachedServer:
		return "MemcachedServer"
	case EventTypeAerospikeClient:
		return "AerospikeClient"
	case EventTypeAerospikeServer:
		return "AerospikeServer"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", t)
	}
}

func (t EventType) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

const (
	MessagingSend    = "send"
	MessagingReceive = "receive"
	MessagingPublish = "publish"
	MessagingProcess = "process"
	MessagingSettle  = "settle"
)

func MessagingOperationTypeOf(operationName string) string {
	if operationName == MessagingPublish {
		return MessagingSend
	}
	return operationName
}

// IsAWSMessagingClientOperation reports whether an AWS span describes a
// producer or consumer operation. Administration calls carry no
// messaging.operation.type and are not messaging client operations.
func IsAWSMessagingClientOperation(span *Span) bool {
	if span.AWS == nil {
		return false
	}

	var operationType string
	switch span.SubType {
	case HTTPSubtypeAWSSQS:
		operationType = span.AWS.SQS.OperationType
	case HTTPSubtypeAWSSNS:
		operationType = span.AWS.SNS.OperationType
	default:
		return false
	}

	switch operationType {
	case MessagingSend, MessagingReceive, MessagingSettle:
		return true
	default:
		return false
	}
}

// MessagingSpanKind maps a messaging operation to its span kind. A receive or a
// settle is a client operation rather than a consumer one: OBI observes the
// exchange with the broker, not what the application afterwards does with the
// message, which is what a consumer span describes.
func MessagingSpanKind(operationName string) (trace.SpanKind, bool) {
	switch MessagingOperationTypeOf(operationName) {
	case MessagingSend:
		return trace.SpanKindProducer, true
	case MessagingProcess:
		return trace.SpanKindConsumer, true
	case MessagingReceive, MessagingSettle:
		return trace.SpanKindClient, true
	}
	return trace.SpanKindUnspecified, false
}

func spanKindString(kind trace.SpanKind) string {
	switch kind {
	case trace.SpanKindServer:
		return "SPAN_KIND_SERVER"
	case trace.SpanKindClient:
		return "SPAN_KIND_CLIENT"
	case trace.SpanKindProducer:
		return "SPAN_KIND_PRODUCER"
	case trace.SpanKindConsumer:
		return "SPAN_KIND_CONSUMER"
	}
	return "SPAN_KIND_INTERNAL"
}

type converter struct {
	clock     func() time.Time
	monoClock func() time.Duration
}

var clocks = converter{monoClock: timing.MonoTimeNow, clock: time.Now}

// PidInfo stores different views of the PID of the process that generated the span
type PidInfo struct {
	// HostPID is the PID as seen by the host (root cgroup)
	HostPID app.PID
	// UserID is the PID as seen by the user space.
	// Might differ from HostPID if the process is in a different namespace/cgroup/container/etc.
	UserPID app.PID
	// Namespace for the PIDs
	Namespace uint32
}

type DBError struct {
	ErrorCode   string
	Description string
}

type SQLError struct {
	Code     uint16 `json:"code"`
	SQLState string `json:"sqlState"`
	Message  string `json:"message"`
}

// ResponseStatusCode returns the db.response.status_code value for the error:
// the vendor error code when the protocol provides one (MySQL, SQL Server),
// else the SQLSTATE (PostgreSQL, whose protocol carries no vendor code).
func (e *SQLError) ResponseStatusCode() string {
	if e.Code != 0 {
		return strconv.Itoa(int(e.Code))
	}
	return e.SQLState
}

type MessagingInfo struct {
	Offset    int64 `json:"offset"`
	Partition int   `json:"partition"`
	// HasPartition reports whether Partition and Offset were read from the wire. The
	// consumer group can be known while the partition list was cut by the kernel buffer.
	HasPartition     bool   `json:"hasPartition"`
	ConsumerGroup    string `json:"consumerGroup"`
	SubscriptionName string `json:"subscriptionName"`
}

type GraphQL struct {
	Document      string `json:"document"`
	OperationName string `json:"operationName"`
	OperationType string `json:"operationType"`
}

type Elasticsearch struct {
	DBCollectionName string `json:"dbCollectionName"`
	DocumentID       string `json:"documentId"`
	NodeName         string `json:"nodeName"`
	DBOperationName  string `json:"dbOperationName"`
	DBQueryText      string `json:"dbQueryText"`
	DBSystemName     string `json:"dbSystemName"`
}

type AWS struct {
	// https://opentelemetry.io/docs/specs/semconv/object-stores/s3/
	S3 AWSS3 `json:"s3"`
	// https://opentelemetry.io/docs/specs/semconv/messaging/sqs/
	SQS AWSSQS `json:"sqs"`
	// https://opentelemetry.io/docs/specs/semconv/messaging/sns/
	SNS AWSSNS `json:"sns"`
}

type AWSMeta struct {
	RequestID         string `json:"requestId"`
	ExtendedRequestID string `json:"extendedRequestId"`
	Region            string `json:"region"`
}

type AWSS3 struct {
	Meta   AWSMeta `json:"meta"`
	Method string  `json:"method"`
	Bucket string  `json:"bucket"`
	Key    string  `json:"key"`
}

type AWSSQS struct {
	Meta          AWSMeta `json:"meta"`
	OperationName string  `json:"operationName"`
	OperationType string  `json:"operationType"`
	Destination   string  `json:"destination"`
	QueueURL      string  `json:"queueUrl"`
	MessageID     string  `json:"messageId"`
}

type AWSSNS struct {
	Meta          AWSMeta `json:"meta"`
	OperationName string  `json:"operationName"`
	OperationType string  `json:"operationType"`
	Destination   string  `json:"destination"`
	TopicARN      string  `json:"topicArn"`
	MessageID     string  `json:"messageId"`
	BatchCount    int     `json:"batchCount"`
	ErrorCode     string  `json:"errorCode"`
}

type GenAI struct {
	OpenAI    *VendorOpenAI
	Anthropic *VendorAnthropic
	Gemini    *VendorGemini
	// Qwen reuses VendorOpenAI because DashScope's compatible-mode API
	// returns the same JSON structure as OpenAI.  The native generation
	// API uses slightly different field names (request_id, output,
	// input_tokens/output_tokens) but VendorOpenAI already accommodates
	// both via the shared token-count accessors and the Output field.
	// A separate field (rather than sharing OpenAI) keeps provider
	// routing explicit and allows future divergence without refactoring.
	Qwen             *VendorOpenAI
	Bedrock          *VendorBedrock
	MCP              *MCPCall
	Embedding        *VendorEmbedding
	Rerank           *VendorRerank
	Retrieval        *VendorRetrieval
	Ollama           *VendorOpenAI
	Cohere           *VendorOpenAI
	OpenAICompatible *VendorOpenAI
}

type OpenAIInputTokensDetails struct {
	CachedTokens        TokenCount `json:"cached_tokens"`
	CacheCreationTokens TokenCount `json:"cache_creation_tokens"`
	AudioTokens         TokenCount `json:"audio_tokens"`
}

type OpenAIUsage struct {
	InputTokens      TokenCount                 `json:"input_tokens"`
	OutputTokens     TokenCount                 `json:"output_tokens"`
	TotalTokens      TokenCount                 `json:"total_tokens"`
	PromptTokens     TokenCount                 `json:"prompt_tokens"`
	CompletionTokens TokenCount                 `json:"completion_tokens"`
	InputDetails     *OpenAIInputTokensDetails  `json:"input_tokens_details,omitempty"`
	OutputDetails    *OpenAIOutputTokensDetails `json:"output_tokens_details,omitempty"`
}

type OpenAIOutputTokensDetails struct {
	ReasoningTokens          TokenCount `json:"reasoning_tokens"`
	AudioTokens              TokenCount `json:"audio_tokens"`
	AcceptedPredictionTokens TokenCount `json:"accepted_prediction_tokens"`
	RejectedPredictionTokens TokenCount `json:"rejected_prediction_tokens"`
}

type OpenAIError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
}

// ToolCall represents a tool invocation requested by an LLM.
type ToolCall struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	// Arguments is the tool-call input as raw JSON: a string for OpenAI-family
	// providers, an object for Anthropic, Gemini and Ollama.
	Arguments string `json:"arguments,omitempty"`
	Type      string `json:"type,omitempty"`
}

type VendorOpenAI struct {
	OperationName     string          `json:"object"`
	ResponseModel     string          `json:"model"`
	Error             OpenAIError     `json:"error"`
	ID                string          `json:"id"`
	FrequencyPenalty  float64         `json:"frequency_penalty"`
	Temperature       float64         `json:"temperature"`
	TopP              float64         `json:"top_p"`
	Usage             OpenAIUsage     `json:"usage"`
	Output            json.RawMessage `json:"output"`
	Request           OpenAIInput
	Choices           json.RawMessage `json:"choices"`
	Items             json.RawMessage `json:"items"`
	Metadata          json.RawMessage `json:"metadata"`
	Data              json.RawMessage `json:"data"`
	ServiceTier       string          `json:"service_tier,omitempty"`
	SystemFingerprint string          `json:"system_fingerprint,omitempty"`
	APIType           string          `json:"-"`
	ToolCalls         []ToolCall      `json:"-"`
	ProviderName      string          `json:"-"`
	Dimensions        int             `json:"-"`
}

func (ai *VendorOpenAI) GetFinishReasons() []string {
	if len(ai.Choices) == 0 {
		return nil
	}
	var choices []struct {
		FinishReason string `json:"finish_reason"`
	}
	if err := json.Unmarshal(ai.Choices, &choices); err != nil {
		return nil
	}
	var reasons []string
	for _, c := range choices {
		if c.FinishReason != "" {
			reasons = append(reasons, c.FinishReason)
		}
	}
	return reasons
}

func (ai *VendorOpenAI) GetOutput() string {
	return normalizeOpenAIOutput(ai)
}

// InputTokenCount returns the input token count, falling back to total_tokens
// for embeddings since some providers (e.g. native DashScope) report only a total.
func (ai *VendorOpenAI) InputTokenCount() (int, bool) {
	if tokens, reported := ai.Usage.InputTokenCount(); reported {
		return tokens, true
	}
	if ai.OperationName == EmbeddingOperationName {
		if total, reported := ai.Usage.TotalTokens.Get(); reported {
			return total, true
		}
	}
	return 0, false
}

func (ai *VendorOpenAI) GetEmbeddingDimensions() int {
	if ai.Request.Dimensions > 0 {
		return ai.Request.Dimensions
	}
	if d := ai.Request.ParameterDimension(); d > 0 {
		return d
	}
	if ai.Dimensions > 0 {
		return ai.Dimensions
	}
	if n := embeddingLenFromData(ai.Data); n > 0 {
		return n
	}
	return embeddingDimsFromOutput(ai.Output)
}

// embeddingLenFromData returns the vector length from an OpenAI-style embedding
// response body: {"data":[{"embedding":<vector>}]}. Returns 0 when not present.
func embeddingLenFromData(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var data []struct {
		Embedding json.RawMessage `json:"embedding"`
	}
	if err := json.Unmarshal(raw, &data); err != nil || len(data) == 0 {
		return 0
	}
	return embeddingVectorLen(data[0].Embedding)
}

// embeddingDimsFromOutput returns the vector length from a native DashScope
// response `output` object: {"embeddings":[{"embedding":<vector>}]}.
func embeddingDimsFromOutput(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var out struct {
		Embeddings []struct {
			Embedding json.RawMessage `json:"embedding"`
		} `json:"embeddings"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Embeddings) == 0 {
		return 0
	}
	return embeddingVectorLen(out.Embeddings[0].Embedding)
}

// embeddingVectorLen returns the dimension count of a vector encoded either as
// a JSON array of numbers or as a base64 string of packed float32 values.
func embeddingVectorLen(embedding json.RawMessage) int {
	trimmed := bytesTrimSpace(embedding)
	if len(trimmed) == 0 {
		return 0
	}
	if trimmed[0] == '[' {
		var arr []json.Number
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return 0
		}
		return len(arr)
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil || s == "" {
			return 0
		}
		decoded, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(decoded)%4 != 0 {
			return 0
		}
		return len(decoded) / 4 // float32 = 4 bytes
	}
	return 0
}

func bytesTrimSpace(b []byte) []byte {
	start := 0
	for start < len(b) {
		switch b[start] {
		case ' ', '\t', '\n', '\r':
			start++
			continue
		}
		break
	}
	end := len(b)
	for end > start {
		switch b[end-1] {
		case ' ', '\t', '\n', '\r':
			end--
			continue
		}
		break
	}
	return b[start:end]
}

type OpenAIInput struct {
	Input            string          `json:"input"`
	Prompt           string          `json:"prompt"`
	Model            string          `json:"model"`
	Instructions     string          `json:"instructions"`
	Messages         json.RawMessage `json:"messages"`
	Items            json.RawMessage `json:"items"`
	Temperature      float64         `json:"temperature"`
	TopK             int             `json:"top_k,omitempty"`
	Dimensions       int             `json:"dimensions,omitempty"`
	MaxTokens        int             `json:"max_tokens,omitempty"`
	N                int             `json:"n,omitempty"`
	Stop             json.RawMessage `json:"stop,omitempty"`
	FrequencyPenalty float64         `json:"frequency_penalty,omitempty"`
	PresencePenalty  float64         `json:"presence_penalty,omitempty"`
	Stream           bool            `json:"stream,omitempty"`
	EncodingFormat   string          `json:"encoding_format,omitempty"`
	Seed             *int            `json:"seed,omitempty"`
	Tools            json.RawMessage `json:"tools,omitempty"`
	// Questions retains the Decisions API `questions` array for opt-in export.
	Questions   json.RawMessage `json:"-"`
	ServiceTier string          `json:"service_tier,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	// InputItems retains the Responses and Decisions API `input` array,
	// which cannot be held by the string Input field. Populated only for
	// /v1/responses and /v1/decisions traffic.
	InputItems json.RawMessage `json:"-"`
}

// ParameterDimension extracts the requested embedding dimension from the
// native DashScope "parameters.dimension" field. Returns 0 when absent.
func (air *OpenAIInput) ParameterDimension() int {
	if len(air.Parameters) == 0 {
		return 0
	}
	var p struct {
		Dimension int `json:"dimension"`
	}
	if err := json.Unmarshal(air.Parameters, &p); err != nil {
		return 0
	}
	return p.Dimension
}

func (air *OpenAIInput) GetStopSequences() []string {
	if len(air.Stop) == 0 {
		return nil
	}
	var arr []string
	if err := json.Unmarshal(air.Stop, &arr); err == nil {
		return arr
	}
	var s string
	if err := json.Unmarshal(air.Stop, &s); err == nil {
		return []string{s}
	}
	return nil
}

func (air *OpenAIInput) GetQuestions() string {
	var compact bytes.Buffer
	if err := json.Compact(&compact, air.Questions); err != nil {
		return string(air.Questions)
	}
	return compact.String()
}

func (air *OpenAIInput) GetInput() string {
	if len(air.InputItems) > 0 {
		return normalizeOpenAIResponsesInput(air.InputItems)
	}

	if len(air.Input) > 0 {
		return wrapTextAsInputMessage(air.Input)
	}

	if len(air.Prompt) > 0 {
		return wrapTextAsInputMessage(air.Prompt)
	}

	if len(air.Items) > 0 {
		return string(air.Items)
	}

	return normalizeOpenAIMessages(air.Messages)
}

type VendorAnthropic struct {
	Input     AnthropicRequest
	Output    AnthropicResponse
	ToolCalls []ToolCall `json:"-"`
}

type AnthropicRequest struct {
	MaxTokens     int             `json:"max_tokens"`
	Messages      json.RawMessage `json:"messages"`
	Model         string          `json:"model"`
	Stream        bool            `json:"stream"`
	System        string          `json:"system"`
	Tools         json.RawMessage `json:"tools"`
	Temperature   *float64        `json:"temperature,omitempty"`
	TopP          *float64        `json:"top_p,omitempty"`
	TopK          int             `json:"top_k,omitempty"`
	StopSequences []string        `json:"stop_sequences,omitempty"`
}

type AnthropicResponse struct {
	Model        string          `json:"model"`
	ID           string          `json:"id"`
	Type         string          `json:"type"`
	Role         string          `json:"role"`
	Content      json.RawMessage `json:"content"`
	StopReason   string          `json:"stop_reason"`
	StopSequence *string         `json:"stop_sequence"`
	Usage        AnthropicUsage  `json:"usage"`
	Error        *AnthropicError `json:"error,omitempty"`
	RequestID    string          `json:"request_id"`
}

type AnthropicUsage struct {
	InputTokens              TokenCount              `json:"input_tokens"`
	OutputTokens             TokenCount              `json:"output_tokens"`
	CacheCreationInputTokens TokenCount              `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     TokenCount              `json:"cache_read_input_tokens"`
	ReasoningOutputTokens    TokenCount              `json:"reasoning_output_tokens"`
	CacheCreation            *AnthropicCacheCreation `json:"cache_creation,omitempty"`
	ServiceTier              string                  `json:"service_tier"`
	InferenceGeo             string                  `json:"inference_geo"`
}

type AnthropicCacheCreation struct {
	Ephemeral5mInputTokens TokenCount `json:"ephemeral_5m_input_tokens"`
	Ephemeral1hInputTokens TokenCount `json:"ephemeral_1h_input_tokens"`
}

type AnthropicError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// Google AI Studio (Gemini) types

// DefaultGeminiOperation is the fallback operation name when no operation
// can be extracted from the URL path.
const DefaultGeminiOperation = "generate_content"

type VendorGemini struct {
	Input     GeminiRequest
	Output    GeminiResponse
	Model     string
	Operation string
	IsStream  bool
	ToolCalls []ToolCall `json:"-"`
}

type GeminiRequest struct {
	Contents          json.RawMessage `json:"contents"`
	SystemInstruction *GeminiContent  `json:"systemInstruction,omitempty"`
	Tools             json.RawMessage `json:"tools,omitempty"`
	GenerationConfig  *GeminiGenCfg   `json:"generationConfig,omitempty"`
}

type GeminiContent struct {
	Parts json.RawMessage `json:"parts"`
	Role  string          `json:"role"`
}

type GeminiGenCfg struct {
	Temperature      float64  `json:"temperature"`
	TopP             float64  `json:"topP"`
	TopK             int      `json:"topK"`
	MaxOutputTokens  int      `json:"maxOutputTokens"`
	FrequencyPenalty float64  `json:"frequencyPenalty"`
	PresencePenalty  float64  `json:"presencePenalty"`
	StopSequences    []string `json:"stopSequences,omitempty"`
	Seed             *int     `json:"seed,omitempty"`
	CandidateCount   int      `json:"candidateCount"`
	ResponseMimeType string   `json:"responseMimeType,omitempty"`
}

type GeminiResponse struct {
	Candidates    []GeminiCandidate `json:"candidates"`
	UsageMetadata GeminiUsage       `json:"usageMetadata"`
	ModelVersion  string            `json:"modelVersion"`
	ResponseID    string            `json:"responseId"`
	Error         *GeminiError      `json:"error,omitempty"`
}

type GeminiCandidate struct {
	Content       *GeminiContent  `json:"content"`
	FinishReason  string          `json:"finishReason"`
	SafetyRatings json.RawMessage `json:"safetyRatings,omitempty"`
}

type GeminiUsage struct {
	PromptTokenCount           TokenCount                 `json:"promptTokenCount"`
	CandidatesTokenCount       TokenCount                 `json:"candidatesTokenCount"`
	TotalTokenCount            TokenCount                 `json:"totalTokenCount"`
	ToolUsePromptTokenCount    TokenCount                 `json:"toolUsePromptTokenCount"`
	ThoughtsTokenCount         TokenCount                 `json:"thoughtsTokenCount"`
	CachedContentTokenCount    TokenCount                 `json:"cachedContentTokenCount"`
	PromptTokensDetails        []GeminiModalityTokenCount `json:"promptTokensDetails,omitempty"`
	CacheTokensDetails         []GeminiModalityTokenCount `json:"cacheTokensDetails,omitempty"`
	CandidatesTokensDetails    []GeminiModalityTokenCount `json:"candidatesTokensDetails,omitempty"`
	ToolUsePromptTokensDetails []GeminiModalityTokenCount `json:"toolUsePromptTokensDetails,omitempty"`
}

type GeminiModalityTokenCount struct {
	Modality   string     `json:"modality"`
	TokenCount TokenCount `json:"tokenCount"`
}

type GeminiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Status  string `json:"status"`
}

func (g *VendorGemini) GetFinishReasons() []string {
	var reasons []string
	for _, c := range g.Output.Candidates {
		if c.FinishReason != "" {
			reasons = append(reasons, c.FinishReason)
		}
	}
	return reasons
}

// OperationName returns the Gemini API operation name.
// It falls back to DefaultGeminiOperation when no operation was extracted from the URL.
func (g *VendorGemini) OperationName() string {
	if g.Operation != "" {
		return g.Operation
	}
	return DefaultGeminiOperation
}

func (g *VendorGemini) GetOutput() string {
	return normalizeGeminiOutput(&g.Output)
}

func (g *VendorGemini) GetInput() string {
	return normalizeGeminiInput(g.Input.Contents)
}

func (g *VendorGemini) GetSystemInstruction() string {
	if g.Input.SystemInstruction != nil {
		return normalizeGeminiParts(g.Input.SystemInstruction.Parts)
	}
	return ""
}

// AWS Bedrock types
// Bedrock is a multi-model gateway; request/response shape varies by model family.
// We capture the unified superset using omitempty and RawMessage for variable fields.

type VendorBedrock struct {
	Input       BedrockRequest
	Output      BedrockResponse
	Model       string // extracted from URL path: /model/{modelId}/invoke
	IsStream    bool
	GuardrailID string
}

// BedrockRequest covers the common fields across all model families.
// The messages/prompt/inputText fields differ per model family,
// so we capture them as raw JSON where needed.
type BedrockRequest struct {
	// Anthropic Claude / Amazon Nova format
	Messages    json.RawMessage `json:"messages,omitempty"`
	System      string          `json:"system,omitempty"`
	MaxTokens   int             `json:"max_tokens,omitempty"`
	Temperature float64         `json:"temperature,omitempty"`
	TopP        float64         `json:"top_p,omitempty"`
	TopK        int             `json:"top_k,omitempty"`
	// Amazon Titan format
	InputText            string          `json:"inputText,omitempty"`
	TextGenerationConfig *TitanGenConfig `json:"textGenerationConfig,omitempty"`
	// Meta Llama format
	Prompt    string `json:"prompt,omitempty"`
	MaxGenLen int    `json:"max_gen_len,omitempty"`
	// Tool use (Claude / Nova)
	Tools         json.RawMessage `json:"tools,omitempty"`
	StopSequences []string        `json:"stop_sequences,omitempty"`
}

type TitanGenConfig struct {
	MaxTokenCount int     `json:"maxTokenCount,omitempty"`
	Temperature   float64 `json:"temperature,omitempty"`
	TopP          float64 `json:"topP,omitempty"`
}

// BedrockResponse covers the common response fields across all model families.
type BedrockResponse struct {
	// Anthropic Claude format
	Content    json.RawMessage `json:"content,omitempty"`
	StopReason string          `json:"stop_reason,omitempty"`
	Usage      BedrockUsage    `json:"usage"`
	// Amazon Nova format
	Output         *NovaOutput `json:"output,omitempty"`
	StopReasonNova string      `json:"stopReason,omitempty"`
	// Meta Llama format
	Generation           string     `json:"generation,omitempty"`
	PromptTokenCount     TokenCount `json:"prompt_token_count"`
	GenerationTokenCount TokenCount `json:"generation_token_count"`
	// Amazon Titan format
	Results []TitanResult `json:"results,omitempty"`
	// Error fields appear at the top level of the Bedrock error response body
	ErrorType    string `json:"__type,omitempty"`
	ErrorMessage string `json:"message,omitempty"`
	// Token counts extracted from response headers (not JSON-unmarshalled, set programmatically)
	InputTokens  TokenCount `json:"-"`
	OutputTokens TokenCount `json:"-"`
}

type BedrockUsage struct {
	InputTokens           TokenCount              `json:"inputTokens"`
	OutputTokens          TokenCount              `json:"outputTokens"`
	TotalTokens           TokenCount              `json:"totalTokens"`
	CacheReadInputTokens  TokenCount              `json:"cacheReadInputTokens"`
	CacheWriteInputTokens TokenCount              `json:"cacheWriteInputTokens"`
	CacheDetails          []BedrockCacheDetail    `json:"cacheDetails,omitempty"`
	CacheCreation         *AnthropicCacheCreation `json:"cache_creation,omitempty"`
}

type BedrockCacheDetail struct {
	InputTokens TokenCount `json:"inputTokens"`
	TTL         string     `json:"ttl"`
}

type NovaOutput struct {
	Message *NovaMessage `json:"message,omitempty"`
}

type NovaMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content,omitempty"`
}

type TitanResult struct {
	OutputText       string `json:"outputText"`
	CompletionReason string `json:"completionReason,omitempty"`
}

func (b *VendorBedrock) GetInput() string {
	if len(b.Input.Messages) > 0 {
		return NormalizeAnthropicInput(b.Input.Messages)
	}
	if b.Input.Prompt != "" {
		return wrapTextAsInputMessage(b.Input.Prompt)
	}
	if b.Input.InputText != "" {
		return wrapTextAsInputMessage(b.Input.InputText)
	}
	return ""
}

func (b *VendorBedrock) GetOutput() string {
	// Anthropic Claude: content array (normalized via NormalizeBedrockOutput in tracesgen)
	if len(b.Output.Content) > 0 {
		return string(b.Output.Content)
	}
	// Amazon Nova: output.message.content
	if b.Output.Output != nil && b.Output.Output.Message != nil && len(b.Output.Output.Message.Content) > 0 {
		return wrapTextAsOutputMessage(
			b.Output.Output.Message.Role,
			string(b.Output.Output.Message.Content),
			b.Output.StopReasonNova,
		)
	}
	// Meta Llama: generation
	if b.Output.Generation != "" {
		return wrapTextAsOutputMessage("assistant", b.Output.Generation, b.GetStopReason())
	}
	// Amazon Titan: results[0].outputText
	if len(b.Output.Results) > 0 {
		return wrapTextAsOutputMessage("assistant", b.Output.Results[0].OutputText, b.Output.Results[0].CompletionReason)
	}
	return ""
}

func (b *VendorBedrock) GetSystemInstruction() string {
	return NormalizeSystemInstructions(b.Input.System)
}

func (b *VendorBedrock) GetStopReason() string {
	if b.Output.StopReason != "" {
		return b.Output.StopReason
	}
	if b.Output.StopReasonNova != "" {
		return b.Output.StopReasonNova
	}
	return ""
}

// MCPCall holds parsed data from a Model Context Protocol request/response.
type MCPCall struct {
	Method            string `json:"method"`
	ToolName          string `json:"toolName,omitempty"`
	ToolType          string `json:"toolType,omitempty"`
	ToolCallArguments string `json:"toolCallArguments,omitempty"`
	ToolCallResult    string `json:"toolCallResult,omitempty"`
	ResourceURI       string `json:"resourceUri,omitempty"`
	PromptName        string `json:"promptName,omitempty"`
	SessionID         string `json:"sessionId,omitempty"`
	ProtocolVer       string `json:"protocolVer,omitempty"`
	RequestID         string `json:"requestId,omitempty"`
	ErrorCode         int    `json:"errorCode,omitempty"`
	ErrorMessage      string `json:"errorMessage,omitempty"`
}

// MCP returns the MCP call this span describes, or nil when it describes
// something else.
func (s *Span) MCP() *MCPCall {
	if s.SubType != HTTPSubtypeMCP || s.GenAI == nil {
		return nil
	}
	return s.GenAI.MCP
}

// MCPMethodToolsCall is the MCP method name for a tool call, the one method
// that carries a GenAI operation name.
const MCPMethodToolsCall = "tools/call"

// GenAIOperationName returns the GenAI operation name for the MCP method.
// Semantic conventions set it to execute_tool for a tool call and leave it
// unset for every other method, so that consumers can treat MCP tool calls
// like any other tool call.
func (m *MCPCall) GenAIOperationName() string {
	if m.Method == MCPMethodToolsCall {
		return ExecuteToolOperationName
	}
	return ""
}

// SpanName is the MCP method name, followed by a target when a
// low-cardinality one is available.
func (m *MCPCall) SpanName() string {
	if target := m.lowCardinalityTarget(); target != "" {
		return m.Method + " " + target
	}
	return m.Method
}

func (m *MCPCall) lowCardinalityTarget() string {
	if m.ToolName != "" {
		return m.ToolName
	}
	return m.PromptName
}

type JSONRPC struct {
	Method       string `json:"method"`
	Version      string `json:"version"`
	RequestID    string `json:"requestId"`
	ErrorCode    int    `json:"errorCode,omitempty"`
	ErrorMessage string `json:"errorMessage,omitempty"`
	// ServiceQualified marks a method read out of a header that names a
	// service, which only the Go net/rpc uprobe observes. It survives payload
	// extraction, which overwrites everything else it parses off the wire.
	ServiceQualified bool `json:"-"`
}

// JSONRPCVersionV1 is the version Go's net/rpc/jsonrpc speaks, and the only
// one the Go uprobes report.
const JSONRPCVersionV1 = "1.0"

// QualifiedMethod returns the method in the shape `rpc.method` is defined as:
// the fully-qualified name from the RPC interface perspective, whose semconv
// examples separate the service from the method with a slash
// ('EchoService/Echo').
//
// Only net/rpc names a service, and it does so with a dot, so the last dot
// becomes the separator there. JSON-RPC itself assigns the dot no meaning and
// takes arbitrary method names, so a method nothing qualified is returned as
// it came off the wire: splitting 'inventory.lookup.v2' would claim a service
// boundary nothing observed.
func (j *JSONRPC) QualifiedMethod() string {
	if !j.ServiceQualified {
		return j.Method
	}

	i := strings.LastIndexByte(j.Method, '.')
	if i <= 0 || i == len(j.Method)-1 {
		return j.Method
	}

	return j.Method[:i] + "/" + j.Method[i+1:]
}

// Generic embedding provider types (Voyage AI, Cohere, Jina AI)

// GenAI operation name constants aligned with OTel semantic conventions.
const (
	ChatOperationName           = "chat"
	CompletionOperationName     = "text_completion"
	GenerationOperationName     = "generation"
	InvokeModelOperationName    = "invoke_model"
	EmbeddingOperationName      = "embeddings"
	ResponseOperationName       = "response"
	DecisionOperationName       = "decision"
	ConversationOperationName   = "conversation"
	ExecuteToolOperationName    = "execute_tool"
	ChatKitSessionOperationName = "chatkit.session"
	ChatKitThreadOperationName  = "chatkit.thread"
	OtherOperationName          = "_OTHER"
)

// VendorEmbedding represents a generic embedding API provider such as
// Voyage AI, Cohere, or Jina AI.
type VendorEmbedding struct {
	Provider string
	Model    string
	Input    EmbeddingRequest
	Output   EmbeddingResponse
}

// OperationName returns the canonical embedding operation name.
func (e *VendorEmbedding) OperationName() string {
	return EmbeddingOperationName
}

// Dimensions returns the output vector dimension count, preferring an explicit
// request dimension over the length derived from the response payload.
func (e *VendorEmbedding) Dimensions() int {
	if e.Input.Dimensions > 0 {
		return e.Input.Dimensions
	}
	if e.Input.OutputDimension > 0 {
		return e.Input.OutputDimension
	}
	return e.Output.Dimensions
}

// EmbeddingRequest captures the common fields from embedding API requests.
type EmbeddingRequest struct {
	Model      string          `json:"model"`
	Input      json.RawMessage `json:"input"`
	Dimensions int             `json:"dimensions,omitempty"`
	// Voyage AI and Cohere use "output_dimension" for the requested vector size.
	OutputDimension int `json:"output_dimension,omitempty"`
	// Cohere uses "texts" instead of "input"
	Texts json.RawMessage `json:"texts,omitempty"`
	// OpenAI and Voyage use a single-value "encoding_format"
	EncodingFormat string `json:"encoding_format,omitempty"`
	// Cohere v2 uses an "embedding_types" list
	EmbeddingTypes []string `json:"embedding_types,omitempty"`
	// Jina uses "embedding_type": a string or an array of strings
	EmbeddingType json.RawMessage `json:"embedding_type,omitempty"`
	// Voyage uses "output_dtype" for the output element representation
	OutputDtype string `json:"output_dtype,omitempty"`
}

// EncodingFormats returns the requested output encoding formats, normalized
// across the provider-specific request fields. Returns nil when unspecified.
func (r *EmbeddingRequest) EncodingFormats() []string {
	if len(r.EmbeddingTypes) > 0 {
		return r.EmbeddingTypes
	}
	if types := r.embeddingTypeValues(); len(types) > 0 {
		return types
	}
	if r.OutputDtype != "" {
		if r.EncodingFormat != "" && r.EncodingFormat != r.OutputDtype {
			return []string{r.OutputDtype, r.EncodingFormat}
		}
		return []string{r.OutputDtype}
	}
	if r.EncodingFormat != "" {
		return []string{r.EncodingFormat}
	}
	return nil
}

func (r *EmbeddingRequest) embeddingTypeValues() []string {
	if len(r.EmbeddingType) == 0 {
		return nil
	}
	var arr []string
	if json.Unmarshal(r.EmbeddingType, &arr) == nil {
		return arr
	}
	var s string
	if json.Unmarshal(r.EmbeddingType, &s) == nil && s != "" {
		return []string{s}
	}
	return nil
}

// RequestedDtype returns the element representation requested for the output
// vectors, or empty when unspecified (providers default to float).
func (r *EmbeddingRequest) RequestedDtype() string {
	if r.OutputDtype != "" {
		return r.OutputDtype
	}
	if types := r.embeddingTypeValues(); len(types) > 0 {
		return types[0]
	}
	return r.EncodingFormat
}

// InputCount returns the number of input texts in the request.
// It handles both single-string and array-of-strings formats.
func (r *EmbeddingRequest) InputCount() int {
	raw := r.Input
	if len(raw) == 0 {
		raw = r.Texts
	}
	if len(raw) == 0 {
		return 0
	}
	// Array of strings: count elements
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) == nil {
		return len(arr)
	}
	// Single string
	return 1
}

// EmbeddingResponse captures the common fields from embedding API responses.
type EmbeddingResponse struct {
	Model string         `json:"model"`
	Usage EmbeddingUsage `json:"usage"`
	// Cohere uses meta.billed_units for token counts
	Meta *CohereResponseMeta `json:"meta,omitempty"`
	// Dimensions is derived from the response payload; zero when unknown
	Dimensions int `json:"-"`
}

// EmbeddingUsage captures token usage in embedding responses.
type EmbeddingUsage struct {
	PromptTokens TokenCount `json:"prompt_tokens"`
	TotalTokens  TokenCount `json:"total_tokens"`
}

// CohereResponseMeta captures Cohere-specific response metadata.
type CohereResponseMeta struct {
	BilledUnits *CohereBilledUnits `json:"billed_units,omitempty"`
}

// CohereBilledUnits captures Cohere token billing information.
type CohereBilledUnits struct {
	InputTokens TokenCount `json:"input_tokens"`
}

// VendorRerank holds parsed data from a rerank API request/response.
// Reranking services (Cohere, Jina AI, Voyage AI, etc.) share a similar
// REST API shape: POST /v1/rerank with a JSON body containing model,
// query, and documents.  The provider is identified from the request
// hostname.
type VendorRerank struct {
	Input    RerankRequest
	Output   RerankResponse
	Provider string
}

type RerankRequest struct {
	Model     string          `json:"model"`
	Query     string          `json:"query"`
	TopN      int             `json:"top_n"`
	Documents json.RawMessage `json:"documents"`
	// Some providers nest query/documents under "input" and top_n under "parameters".
	NestedInput *struct {
		Query     string          `json:"query"`
		Documents json.RawMessage `json:"documents"`
	} `json:"input,omitempty"`
	NestedParams *struct {
		TopN int `json:"top_n"`
	} `json:"parameters,omitempty"`
}

func (r *RerankRequest) GetQuery() string {
	if r.Query != "" {
		return r.Query
	}
	if r.NestedInput != nil {
		return r.NestedInput.Query
	}
	return ""
}

func (r *RerankRequest) GetDocuments() json.RawMessage {
	if len(r.Documents) > 0 {
		return r.Documents
	}
	if r.NestedInput != nil {
		return r.NestedInput.Documents
	}
	return nil
}

func (r *RerankRequest) GetTopN() int {
	if r.TopN > 0 {
		return r.TopN
	}
	if r.NestedParams != nil && r.NestedParams.TopN > 0 {
		return r.NestedParams.TopN
	}
	return 0
}

type RerankResponse struct {
	ID      string          `json:"id"`
	Model   string          `json:"model"`
	Results json.RawMessage `json:"results"`
	Usage   RerankUsage     `json:"usage"`
	Meta    *RerankMeta     `json:"meta,omitempty"`
	Error   *RerankError    `json:"error,omitempty"`
	// Some providers nest results under "output".
	NestedOutput *struct {
		Results json.RawMessage `json:"results"`
	} `json:"output,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

func (r *RerankResponse) GetResults() json.RawMessage {
	if len(r.Results) > 0 {
		return r.Results
	}
	if r.NestedOutput != nil {
		return r.NestedOutput.Results
	}
	return nil
}

func (r *RerankResponse) GetID() string {
	if r.ID != "" {
		return r.ID
	}
	return r.RequestID
}

// RerankMeta represents Cohere-style metadata in the rerank response.
type RerankMeta struct {
	BilledUnits *RerankBilledUnits `json:"billed_units,omitempty"`
	Tokens      *RerankMetaTokens  `json:"tokens,omitempty"`
}

type RerankBilledUnits struct {
	SearchUnits float64 `json:"search_units"`
}

type RerankMetaTokens struct {
	InputTokens TokenCount `json:"input_tokens"`
}

type RerankUsage struct {
	TotalTokens  TokenCount `json:"total_tokens"`
	PromptTokens TokenCount `json:"prompt_tokens"`
	SearchUnits  int        `json:"search_units"`
}

type RerankError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// GetInput returns a JSON representation of the rerank input (query + documents).
func (v *VendorRerank) GetInput() string {
	query := v.Input.GetQuery()
	docs := v.Input.GetDocuments()
	if query == "" && len(docs) == 0 {
		return ""
	}
	obj := struct {
		Query     string          `json:"query,omitempty"`
		Documents json.RawMessage `json:"documents,omitempty"`
	}{
		Query:     query,
		Documents: docs,
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(b)
}

// GetOutput returns a JSON representation of the rerank output (results).
func (v *VendorRerank) GetOutput() string {
	results := v.Output.GetResults()
	if len(results) == 0 {
		return ""
	}
	return string(results)
}

// Vector retrieval provider types (Pinecone, Qdrant, Milvus, Chroma, Weaviate, etc.)

// RetrievalOperationName is the canonical operation name for vector
// retrieval spans, aligned with the OpenTelemetry GenAI semantic
// conventions (gen_ai.operation.name = "retrieval").
const RetrievalOperationName = "retrieval"

// VendorRetrieval holds parsed data from a vector database retrieval
// (similarity search) request/response. Vector stores differ significantly
// in their request/response shape, so both Input and Output keep only the
// fields that are common or easy to recover across providers.
type VendorRetrieval struct {
	Provider string
	Input    RetrievalRequest
	Output   RetrievalResponse
}

// OperationName returns the canonical retrieval operation name.
func (r *VendorRetrieval) OperationName() string {
	return RetrievalOperationName
}

// GetCollection returns the collection / index / namespace name, checking
// the provider-specific aliases in order.
func (r *VendorRetrieval) GetCollection() string {
	if r.Input.Collection != "" {
		return r.Input.Collection
	}
	if r.Input.CollectionName != "" {
		return r.Input.CollectionName
	}
	if r.Input.CollectionSnake != "" {
		return r.Input.CollectionSnake
	}
	return r.Input.Namespace
}

// RetrievalRequest captures the common fields from vector search request
// bodies across Pinecone, Qdrant, Milvus, Chroma and Weaviate. Unknown
// fields are ignored; missing fields are harmless.
type RetrievalRequest struct {
	// Model is the embedding model used, when reported by the request body
	// (rarely present; most vector stores do not require a model).
	Model string `json:"model,omitempty"`
	// Collection / index name when the provider places it in the body
	// (Pinecone uses namespace, Milvus uses collectionName, Chroma uses collection).
	Collection      string `json:"collection,omitempty"`
	CollectionName  string `json:"collectionName,omitempty"`
	CollectionSnake string `json:"collection_name,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	// TopK / limit for similarity search results.
	// Pinecone/Qdrant use "topK"/"top_k", Milvus/Chroma use "limit".
	TopK      int `json:"topK,omitempty"`
	TopKSnake int `json:"top_k,omitempty"`
	Limit     int `json:"limit,omitempty"`
}

// GetTopK returns the top-k value from whichever field was populated.
func (r *RetrievalRequest) GetTopK() int {
	if r.TopK > 0 {
		return r.TopK
	}
	if r.TopKSnake > 0 {
		return r.TopKSnake
	}
	return r.Limit
}

// RetrievalResponse captures the common fields from vector search response
// bodies.
type RetrievalResponse struct {
	ID    string         `json:"id,omitempty"`
	Model string         `json:"model,omitempty"`
	Usage RetrievalUsage `json:"usage"`
}

// RetrievalUsage captures optional token usage information returned by
// embedding-aware vector stores.
type RetrievalUsage struct {
	TotalTokens  TokenCount `json:"total_tokens"`
	PromptTokens TokenCount `json:"prompt_tokens"`
}

type SpanLink struct {
	TraceID    trace.TraceID `json:"traceID"`
	SpanID     trace.SpanID  `json:"spanID"`
	TraceFlags uint8         `json:"traceFlags,string"`
}

// ResponseObservation mirrors the kernel's enum http_response_observation: how much of
// the response instrumentation saw.
type ResponseObservation uint8

const (
	// ResponseParsed is the ordinary case: a response was read and Status carries it.
	// It is the zero value, so spans built outside the eBPF path need not set it.
	ResponseParsed ResponseObservation = iota
	// ResponseReceived means the peer answered and no probe parsed the response. The
	// end timestamp is when watching stopped, so the duration overstates the request.
	ResponseReceived
	// ResponseSilent means nothing came back and the local process closed the socket.
	// The close ended the request, so the duration is a measurement.
	ResponseSilent
	// ResponseUnread means the response arrived and no probe could parse it. The end
	// timestamp came from the response's own bytes, so the duration is a measurement.
	ResponseUnread
)

// Span contains the information being submitted by the following nodes in the graph.
// It enables comfortable handling of data from Go.
// REMINDER: any attribute here must be also added to the functions SpanOTELGetters
// and SpanPromGetters in pkg/appolly/app/request/span_getters_providers.go and
// getDefinitions in pkg/export/attributes/attr_defs.go
type Span struct {
	Type             EventType      `json:"type"`
	SpanKind         trace.SpanKind `json:"-"`
	Flags            uint8          `json:"-"`
	ProtoVersion     ProtoVersion   `json:"-"`
	UserAgent        string         `json:"-"`
	Method           string         `json:"-"`
	Path             string         `json:"-"`
	FullPath         string         `json:"-"`
	Route            string         `json:"-"`
	Peer             string         `json:"peer"`
	PeerPort         int            `json:"peerPort,string"`
	Host             string         `json:"host"`
	HostPort         int            `json:"hostPort,string"`
	RequestAuthority string         `json:"-"`
	Status           int            `json:"-"`
	ResponseLength   int64          `json:"-"`
	ContentLength    int64          `json:"-"`
	DBBatchSize      int            `json:"-"`
	RequestStart     int64          `json:"-"`
	Start            int64          `json:"-"`
	End              int64          `json:"-"`
	Service          svc.Attrs      `json:"-"`
	TraceID          trace.TraceID  `json:"traceID"`
	SpanID           trace.SpanID   `json:"spanID"`
	ParentSpanID     trace.SpanID   `json:"parentSpanID"`
	// ParentConditional marks a parent that may already have finished when this
	// span started: BPF cannot tell at that moment, so the pipeline settles the
	// link against the parent span's real end timestamp before export.
	ParentConditional bool           `json:"-"`
	TraceFlags        uint8          `json:"traceFlags,string"`
	Links             []SpanLink     `json:"links,omitempty"`
	Pid               PidInfo        `json:"-"`
	PeerName          string         `json:"peerName"`
	HostName          string         `json:"hostName"`
	OtherNamespace    string         `json:"-"`
	OtherK8SNamespace string         `json:"-"`
	Statement         string         `json:"-"`
	SubType           int            `json:"-"`
	DBError           DBError        `json:"-"`
	DBNamespace       string         `json:"-"`
	DBQuerySummary    string         `json:"-"`
	DBSystem          string         `json:"-"`
	SQLCommand        string         `json:"-"`
	SQLError          *SQLError      `json:"-"`
	MessagingInfo     *MessagingInfo `json:"-"`
	GraphQL           *GraphQL       `json:"-"`
	Elasticsearch     *Elasticsearch `json:"-"`
	AWS               *AWS           `json:"-"`
	GenAI             *GenAI         `json:"-"`
	JSONRPC           *JSONRPC       `json:"-"`

	// DBQueryTextSanitized is db.query.text with literal values replaced, for
	// protocols whose rendered query text loses the argument boundaries.
	DBQueryTextSanitized string `json:"-"`

	// Anything but ResponseParsed means Status holds no observation. Whether the
	// duration is a measurement is recorded separately, by ignoreDurations.
	ResponseObservation ResponseObservation `json:"-"`

	ISO8583References   *ISO8583References `json:"-"`
	ISO8583Field7Timing bool               `json:"-"`
	ISO8583Outcome      ISO8583AuthOutcome `json:"-"`

	// RequestHeaders stores extracted HTTP request headers based on enrichment rules.
	// Keys are canonical header names, values are all header values (possibly obfuscated).
	RequestHeaders map[string][]string `json:"requestHeaders,omitempty"`
	// ResponseHeaders stores extracted HTTP response headers based on enrichment rules.
	ResponseHeaders map[string][]string `json:"responseHeaders,omitempty"`

	// RequestBodyContent stores the extracted HTTP request body (JSON string, possibly with obfuscated fields).
	RequestBodyContent string `json:"requestBodyContent,omitempty"`
	// ResponseBodyContent stores the extracted HTTP response body (JSON string, possibly with obfuscated fields).
	ResponseBodyContent string `json:"responseBodyContent,omitempty"`

	// OverrideTraceName is set under some conditions, like spanmetrics reaching the maximum
	// cardinality for trace names.
	OverrideTraceName string `json:"-"`

	// ManualOTelJSON stores OTLP JSON emitted by the Go Auto SDK bridge.
	ManualOTelJSON []byte `json:"-"`

	// CudaDevice* name the GPU a CUDA call ran on, as reported by the CUDA
	// introspection APIs the process itself calls. CudaDeviceKnown is set only
	// when the calling thread's current device was actually observed; when it is
	// false the index, UUID and model are not meaningful and must be omitted.
	CudaDeviceKnown bool   `json:"-"`
	CudaDeviceIndex uint32 `json:"-"`
	CudaDeviceUUID  string `json:"-"`
	CudaDeviceModel string `json:"-"`
}

func (s *Span) Inside(parent *Span) bool {
	return s.RequestStart >= parent.RequestStart && s.End <= parent.End
}

// InternalSignal returns whether a span is not aimed to be exported as a metric
// or a trace, because it's used to internally send messages through the pipeline.
func (s *Span) InternalSignal() bool {
	return s.Type == EventTypeProcessAlive
}

// helper attribute functions used by JSON serialization
type SpanAttributes map[string]string

func spanAttributes(s *Span) SpanAttributes {
	switch s.Type {
	case EventTypeHTTP:
		attrs := SpanAttributes{
			"method":      s.Method,
			"status":      strconv.Itoa(s.Status),
			"url":         s.Path,
			"contentLen":  strconv.FormatInt(s.ContentLength, 10),
			"responseLen": strconv.FormatInt(s.ResponseLength, 10),
			"route":       s.Route,
			"clientAddr":  SpanPeer(s),
			"serverAddr":  SpanHost(s),
			"serverPort":  strconv.Itoa(s.HostPort),
		}
		if s.SubType == HTTPSubtypeGraphQL && s.GraphQL != nil {
			attrs["graphqlOperationName"] = s.GraphQL.OperationName
			attrs["graphqlOperationType"] = s.GraphQL.OperationType
		}
		if s.SubType == HTTPSubtypeJSONRPC && s.JSONRPC != nil {
			attrs["jsonrpcMethod"] = s.JSONRPC.Method
			attrs["jsonrpcVersion"] = s.JSONRPC.Version
			attrs["jsonrpcRequestId"] = s.JSONRPC.RequestID
			attrs["jsonrpcErrorCode"] = strconv.Itoa(s.JSONRPC.ErrorCode)
			if s.JSONRPC.ErrorMessage != "" {
				attrs["jsonrpcErrorMessage"] = s.JSONRPC.ErrorMessage
			}
		}

		addHeaderAttributes(attrs, s)
		return attrs
	case EventTypeHTTPClient:
		attrs := SpanAttributes{
			"method":     s.Method,
			"status":     strconv.Itoa(s.Status),
			"url":        s.Path,
			"clientAddr": SpanPeer(s),
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
		}
		if s.SubType == HTTPSubtypeElasticsearch && s.Elasticsearch != nil {
			attrs["dbCollectionName"] = s.Elasticsearch.DBCollectionName
			attrs["documentID"] = s.Elasticsearch.DocumentID
			attrs["nodeName"] = s.Elasticsearch.NodeName
			attrs["dbNamespace"] = s.DBNamespace
			attrs["dbOperationName"] = s.Elasticsearch.DBOperationName
			attrs["dbQueryText"] = s.Elasticsearch.DBQueryText
			attrs["dbSystemName"] = s.Elasticsearch.DBSystemName
		}
		if s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
			s3 := s.AWS.S3
			attrs["awsRequestID"] = s3.Meta.RequestID
			attrs["awsExtendedRequestID"] = s3.Meta.ExtendedRequestID
			attrs["awsRegion"] = s3.Meta.Region
			attrs["awsS3Method"] = s3.Method
			attrs["awsS3Bucket"] = s3.Bucket
			attrs["awsS3Key"] = s3.Key
		}
		if s.SubType == HTTPSubtypeAWSSQS && s.AWS != nil {
			sqs := s.AWS.SQS
			attrs["awsRequestID"] = sqs.Meta.RequestID
			attrs["awsRegion"] = sqs.Meta.Region
			attrs["awsSQSOperationName"] = sqs.OperationName
			attrs["awsSQSOperationType"] = sqs.OperationType
			attrs["awsSQSDestination"] = sqs.Destination
			attrs["awsSQSQueueURL"] = sqs.QueueURL
			attrs["awsSQSMessageID"] = sqs.MessageID
		}
		if s.SubType == HTTPSubtypeAWSSNS && s.AWS != nil {
			sns := s.AWS.SNS
			attrs["awsRequestID"] = sns.Meta.RequestID
			attrs["awsRegion"] = sns.Meta.Region
			attrs["awsSNSOperationName"] = sns.OperationName
			attrs["awsSNSOperationType"] = sns.OperationType
			attrs["awsSNSDestination"] = sns.Destination
			attrs["awsSNSTopicARN"] = sns.TopicARN
			attrs["awsSNSMessageID"] = sns.MessageID
			if sns.OperationName == "PublishBatch" {
				attrs["awsSNSBatchCount"] = strconv.Itoa(sns.BatchCount)
			}
			if sns.ErrorCode != "" {
				attrs["errorType"] = sns.ErrorCode
			}
		}
		if s.SubType == HTTPSubtypeSQLPP {
			attrs["dbCollectionName"] = s.Route
			attrs["dbOperationName"] = s.Method
			attrs["dbQueryText"] = s.Statement
			attrs["dbSystemName"] = s.DBSystem
			attrs["dbNamespace"] = s.DBNamespace
			if s.DBError.ErrorCode != "" {
				attrs["errorType"] = s.DBError.ErrorCode
				attrs["errorDescription"] = s.DBError.Description
			}
		}
		addHeaderAttributes(attrs, s)
		return attrs
	case EventTypeGRPC:
		attrs := SpanAttributes{
			"status":     strconv.Itoa(s.Status),
			"clientAddr": SpanPeer(s),
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
		}
		addGRPCMethodAttributes(attrs, s)
		return attrs
	case EventTypeGRPCClient:
		attrs := SpanAttributes{
			"status":     strconv.Itoa(s.Status),
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
		}
		addGRPCMethodAttributes(attrs, s)
		return attrs
	case EventTypeSQLClient, EventTypeSQLServer:
		var (
			code              uint16
			sqlState, message string
		)

		if s.SQLError != nil {
			code = s.SQLError.Code
			sqlState = s.SQLError.SQLState
			message = s.SQLError.Message
		}

		return SpanAttributes{
			"serverAddr":       SpanHost(s),
			"serverPort":       strconv.Itoa(s.HostPort),
			"operation":        s.Method,
			"table":            s.Path,
			"statement":        s.Statement,
			"sqlCommand":       s.SQLCommand,
			"errorCode":        strconv.FormatUint(uint64(code), 10),
			"sqlState":         sqlState,
			"errorMessage":     message,
			"errorDescription": s.SQLErrorDescription(),
		}
	case EventTypeRedisServer, EventTypeRedisClient:
		return SpanAttributes{
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
			"operation":  s.Method,
			"statement":  s.Statement,
			"query":      s.Path,
		}
	case EventTypeKafkaServer, EventTypeKafkaClient, EventTypeMQTTServer, EventTypeMQTTClient, EventTypeAMQPClient:
		attrs := SpanAttributes{
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
			"operation":  s.Method,
			"clientId":   s.Statement,
			"topic":      s.Path,
		}
		if s.MessagingInfo != nil {
			if s.MessagingInfo.HasPartition {
				attrs["partition"] = strconv.FormatUint(uint64(s.MessagingInfo.Partition), 10)
				if s.Method == MessagingProcess {
					attrs["offset"] = strconv.FormatUint(uint64(s.MessagingInfo.Offset), 10)
				}
			}
			if s.MessagingInfo.ConsumerGroup != "" {
				attrs["consumerGroup"] = s.MessagingInfo.ConsumerGroup
			}
			if s.MessagingInfo.SubscriptionName != "" {
				attrs["subscriptionName"] = s.MessagingInfo.SubscriptionName
			}
		}
		return attrs
	case EventTypeNATSServer, EventTypeNATSClient:
		return SpanAttributes{
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
			"operation":  s.Method,
			"clientId":   s.Statement,
			"subject":    s.Path,
		}
	case EventTypeISO8583Client, EventTypeISO8583Server:
		attrs := SpanAttributes{
			"serverAddr":                      SpanHost(s),
			"serverPort":                      strconv.Itoa(s.HostPort),
			attr.ISO8583MTI.Prom():            s.Method,
			attr.ISO8583DurationSource.Prom(): s.ISO8583DurationSource(),
		}
		if refs := s.ISO8583References; refs != nil {
			if refs.STAN != "" {
				attrs[attr.ISO8583STAN.Prom()] = refs.STAN
			}
			if refs.RRN != "" {
				attrs[attr.ISO8583RRN.Prom()] = refs.RRN
			}
		}
		return attrs
	case EventTypeSunRPCServer, EventTypeSunRPCClient:
		attrs := SpanAttributes{
			"serverAddr":                  SpanHost(s),
			"serverPort":                  strconv.Itoa(s.HostPort),
			attr.OncRPCProgramName.Prom(): s.Path,
			attr.OncRPCVersion.Prom():     strconv.Itoa(s.SubType),
			attr.OncRPCAuthFlavor.Prom():  s.Statement,
			"status":                      strconv.Itoa(s.Status),
		}
		if procRoute := s.SunRPCProcedureRouteForExport(); procRoute != "" {
			attrs[attr.OncRPCProcedureNumber.Prom()] = procRoute
		}
		if procName := s.SunRPCProcedureNameForExport(); procName != "" {
			attrs[attr.OncRPCProcedureName.Prom()] = procName
		}
		return attrs
	case EventTypeGPUCudaKernelLaunch:
		return SpanAttributes{
			"gridSize":  strconv.FormatInt(s.ContentLength, 10),
			"blockSize": strconv.Itoa(s.SubType),
		}
	case EventTypeGPUCudaMalloc:
		return SpanAttributes{
			"size": strconv.FormatInt(s.ContentLength, 10),
		}
	case EventTypeGPUCudaMemcpy:
		return SpanAttributes{
			"size": strconv.FormatInt(s.ContentLength, 10),
			"kind": CudaMemcpyName(s.SubType),
		}
	case EventTypeGPUCudaFree, EventTypeGPUCudaMemset, EventTypeGPUCudaHostRegister:
		return SpanAttributes{
			"size": strconv.FormatInt(s.ContentLength, 10),
		}
	case EventTypeGPUCudaStreamCreate, EventTypeGPUCudaStreamDestroy,
		EventTypeGPUCudaEventRecord, EventTypeGPUCudaEventSynchronize,
		EventTypeGPUCudaStreamSynchronize, EventTypeGPUCudaDeviceSynchronize:
		return SpanAttributes{}
	case EventTypeMongoClient:
		return SpanAttributes{
			"serverAddr": SpanHost(s),
			"serverPort": strconv.Itoa(s.HostPort),
			"operation":  s.Method,
			"table":      s.Path,
		}
	case EventTypeAerospikeClient, EventTypeAerospikeServer:
		attrs := SpanAttributes{
			"serverAddr":      SpanHost(s),
			"serverPort":      strconv.Itoa(s.HostPort),
			"dbOperationName": s.Method,
			"dbNamespace":     s.DBNamespace,
		}
		if s.Path != "" {
			attrs["dbCollectionName"] = s.Path
		}
		if s.DBError.ErrorCode != "" {
			attrs["errorType"] = s.DBError.ErrorCode
			attrs["errorDescription"] = s.DBError.Description
		}
		return attrs
	}

	return SpanAttributes{}
}

func addGRPCMethodAttributes(attrs SpanAttributes, s *Span) {
	method, original := GRPCMethod(s)
	attrs["method"] = method
	if original != "" {
		attrs["methodOriginal"] = original
	}
}

func addHeaderAttributes(attrs SpanAttributes, s *Span) {
	for name, values := range s.RequestHeaders {
		attrs[attr.HTTPRequestHeaderKey(name)] = strings.Join(values, ", ")
	}
	for name, values := range s.ResponseHeaders {
		attrs[attr.HTTPResponseHeaderKey(name)] = strings.Join(values, ", ")
	}
}

func (s *Span) SQLErrorDescription() string {
	if s.SQLError == nil {
		return ""
	}

	var codeString string
	if s.SQLError.Code == 0 {
		codeString = "NA"
	} else {
		codeString = strconv.FormatUint(uint64(s.SQLError.Code), 10)
	}

	if s.SQLCommand == "" {
		return fmt.Sprintf(
			"SQL Server errored: error_code=%s sql_state=%s message=%s",
			codeString, s.SQLError.SQLState, s.SQLError.Message,
		)
	}

	return fmt.Sprintf(
		"SQL Server errored for command 'COM_%s': error_code=%s sql_state=%s message=%s",
		s.SQLCommand, codeString, s.SQLError.SQLState, s.SQLError.Message,
	)
}

func (s Span) MarshalJSON() ([]byte, error) {
	type JSONSpan Span

	t := s.Timings()
	start := t.RequestStart.UnixMicro()
	handlerStart := t.Start.UnixMicro()
	end := t.End.UnixMicro()
	duration := t.End.Sub(t.RequestStart)
	handlerDuration := t.End.Sub(t.Start)

	aux := struct {
		JSONSpan
		Kind              string         `json:"kind"`
		Start             int64          `json:"start,string"`
		HandlerStart      int64          `json:"handlerStart,string"`
		End               int64          `json:"end,string"`
		Duration          string         `json:"duration"`
		DurationUS        int64          `json:"durationUSec,string"`
		HandlerDuration   string         `json:"handlerDuration"`
		HandlerDurationUS int64          `json:"handlerDurationUSec,string"`
		Attributes        SpanAttributes `json:"attributes"`
	}{
		JSONSpan:          JSONSpan(s),
		Kind:              s.ServiceGraphKind(),
		Start:             start,
		HandlerStart:      handlerStart,
		End:               end,
		Duration:          duration.String(),
		DurationUS:        duration.Microseconds(),
		HandlerDuration:   handlerDuration.String(),
		HandlerDurationUS: handlerDuration.Microseconds(),
		Attributes:        spanAttributes(&s),
	}

	return json.Marshal(aux)
}

type Timings struct {
	RequestStart time.Time
	Start        time.Time
	End          time.Time
}

func (s *Span) Timings() Timings {
	now := clocks.clock()
	monoNow := clocks.monoClock()
	startDelta := monoNow - time.Duration(s.Start)
	endDelta := monoNow - time.Duration(s.End)
	goStartDelta := monoNow - time.Duration(s.RequestStart)

	return Timings{
		RequestStart: now.Add(-goStartDelta),
		Start:        now.Add(-startDelta),
		End:          now.Add(-endDelta),
	}
}

func (s *Span) IsValid() bool {
	if (len(s.Method) > 0 && !utf8.ValidString(s.Method)) ||
		(len(s.Path) > 0 && !utf8.ValidString(s.Path)) {
		return false
	}

	if s.End < s.Start {
		return false
	}

	return true
}

func (s *Span) IsClientSpan() bool {
	if s.Type == EventTypeManualSpan {
		return s.SpanKind == trace.SpanKindClient || s.SpanKind == trace.SpanKindProducer
	}

	switch s.Type {
	case EventTypeGRPCClient, EventTypeDNS, EventTypeHTTPClient, EventTypeRedisClient, EventTypeKafkaClient, EventTypeMQTTClient, EventTypeNATSClient, EventTypeAMQPClient, EventTypeSunRPCClient, EventTypeSQLClient, EventTypeMongoClient, EventTypeFailedConnect, EventTypeCouchbaseClient, EventTypeMemcachedClient, EventTypeAerospikeClient, EventTypeISO8583Client:
		return true
	}

	return false
}

func (s *Span) IsHTTPSpan() bool {
	return s.Type == EventTypeHTTP || s.Type == EventTypeHTTPClient
}

const (
	StatusCodeUnset = "STATUS_CODE_UNSET"
	StatusCodeError = "STATUS_CODE_ERROR"
	StatusCodeOk    = "STATUS_CODE_OK"
)

func SpanStatusCode(span *Span) string {
	switch span.Type {
	case EventTypeHTTP, EventTypeHTTPClient:
		return HTTPSpanStatusCode(span)
	case EventTypeGRPC, EventTypeGRPCClient:
		return GrpcSpanStatusCode(span)
	case EventTypeSQLClient, EventTypeSQLServer, EventTypeRedisClient, EventTypeRedisServer, EventTypeMongoClient, EventTypeDNS, EventTypeCouchbaseClient, EventTypeMemcachedClient, EventTypeMemcachedServer, EventTypeSunRPCClient, EventTypeSunRPCServer, EventTypeAerospikeClient, EventTypeAerospikeServer:
		if span.Status != 0 {
			return StatusCodeError
		}
		return StatusCodeUnset
	case EventTypeManualSpan:
		switch span.Status {
		case int(codes.Error):
			return StatusCodeError
		case int(codes.Ok):
			return StatusCodeOk
		}
		return StatusCodeUnset
	case EventTypeFailedConnect:
		return StatusCodeError
	}
	return StatusCodeUnset
}

func SpanDBStatusMessage(span *Span, dbError string) string {
	if span.Status != 0 && dbError != "" {
		return dbError
	}
	return ""
}

func (s *Span) IsDBSpan() bool {
	switch s.Type {
	case EventTypeRedisClient, EventTypeRedisServer, EventTypeMongoClient, EventTypeCouchbaseClient, EventTypeMemcachedClient, EventTypeMemcachedServer, EventTypeSQLClient, EventTypeSQLServer, EventTypeAerospikeClient, EventTypeAerospikeServer:
		return true
	case EventTypeHTTPClient:
		if s.SubType == HTTPSubtypeSQLPP {
			return true
		}
	}

	return false
}

func SpanStatusMessage(span *Span) string {
	switch span.Type {
	case EventTypeManualSpan:
		return span.Path
	case EventTypeHTTPClient, EventTypeHTTP:
		if span.SubType == HTTPSubtypeJSONRPC && span.JSONRPC != nil && span.JSONRPC.ErrorMessage != "" {
			return span.JSONRPC.ErrorMessage
		}
		if mcp := span.MCP(); mcp != nil && mcp.ErrorMessage != "" {
			return mcp.ErrorMessage
		}
	case EventTypeDNS:
		if span.Status != 0 {
			return dnsparser.RCode(span.Status).String()
		}
	}
	return ""
}

// HTTPSpanStatusCode https://opentelemetry.io/docs/specs/otel/trace/semantic_conventions/http/#status
func HTTPSpanStatusCode(span *Span) string {
	// No response was read, so there is nothing to judge. Not even a reset: sock_error()
	// clears sk_err on the application's read, which precedes the close, so a peer that
	// failed and a client that gave up are indistinguishable by then.
	if span.ResponseObservation != ResponseParsed {
		return StatusCodeUnset
	}

	if span.Status == 0 {
		return StatusCodeError
	}

	// SNS batches can fail individual entries while returning HTTP 200.
	if span.SubType == HTTPSubtypeAWSSNS && span.AWS != nil && span.AWS.SNS.ErrorCode != "" {
		return StatusCodeError
	}

	// JSON-RPC errors are signaled in the response body, not via HTTP status code.
	if span.SubType == HTTPSubtypeJSONRPC && span.JSONRPC != nil && span.JSONRPC.ErrorCode != 0 {
		return StatusCodeError
	}

	// MCP errors are signaled in the JSON-RPC response body.
	if mcp := span.MCP(); mcp != nil && mcp.ErrorCode != 0 {
		return StatusCodeError
	}

	if httpStatusFailed(span) {
		return StatusCodeError
	}

	// A provider can report a failure inside a 2xx response, per the OTel
	// GenAI spec: https://opentelemetry.io/docs/specs/semconv/gen-ai/openai/
	if span.Type == EventTypeHTTPClient && span.GenAIFailed() {
		return StatusCodeError
	}

	return StatusCodeUnset
}

func httpStatusFailed(span *Span) bool {
	if span.Type == EventTypeHTTPClient {
		return span.Status >= 400
	}
	return span.Status >= 500
}

var (
	grpcStatusCodeOK               = int(grpc_codes.OK)
	grpcStatusCodeUnknown          = int(grpc_codes.Unknown)
	grpcStatusCodeDeadlineExceeded = int(grpc_codes.DeadlineExceeded)
	grpcStatusCodeUnimplemented    = int(grpc_codes.Unimplemented)
	grpcStatusCodeInternal         = int(grpc_codes.Internal)
	grpcStatusCodeUnavailable      = int(grpc_codes.Unavailable)
	grpcStatusCodeDataLoss         = int(grpc_codes.DataLoss)
)

// GrpcSpanStatusCode https://opentelemetry.io/docs/specs/otel/trace/semantic_conventions/rpc/#grpc-status
func GrpcSpanStatusCode(span *Span) string {
	if span.Type == EventTypeGRPCClient && span.Status != grpcStatusCodeOK {
		return StatusCodeError
	}
	switch span.Status {
	case grpcStatusCodeOK:
		return StatusCodeUnset
	case grpcStatusCodeUnknown, grpcStatusCodeDeadlineExceeded, grpcStatusCodeUnimplemented,
		grpcStatusCodeInternal, grpcStatusCodeUnavailable, grpcStatusCodeDataLoss:
		return StatusCodeError
	}

	return StatusCodeUnset
}

func (s *Span) RequestBodyLength() int64 {
	// The value -1 indicates that the length is unknown.
	if s.ContentLength < 0 {
		return 0
	}

	return s.ContentLength
}

func (s *Span) ResponseBodyLength() int64 {
	// The value -1 indicates that the length is unknown.
	if s.ResponseLength < 0 {
		return 0
	}

	return s.ResponseLength
}

// ServiceGraphKind returns the Kind string representation that is compliant with service graph metrics specification
func (s *Span) ServiceGraphKind() string {
	if s.Type == EventTypeManualSpan {
		return spanKindString(s.SpanKind)
	}

	switch s.Type {
	case EventTypeHTTP, EventTypeGRPC, EventTypeSunRPCServer, EventTypeRedisServer, EventTypeMemcachedServer, EventTypeSQLServer, EventTypeAerospikeServer, EventTypeISO8583Server:
		return "SPAN_KIND_SERVER"
	case EventTypeHTTPClient, EventTypeGRPCClient, EventTypeSQLClient, EventTypeRedisClient, EventTypeMongoClient, EventTypeFailedConnect, EventTypeCouchbaseClient, EventTypeMemcachedClient, EventTypeSunRPCClient, EventTypeAerospikeClient, EventTypeISO8583Client:
		return "SPAN_KIND_CLIENT"
	case EventTypeKafkaClient, EventTypeKafkaServer,
		EventTypeMQTTClient, EventTypeMQTTServer,
		EventTypeNATSClient, EventTypeNATSServer,
		EventTypeAMQPClient:
		if kind, ok := MessagingSpanKind(s.Method); ok {
			return spanKindString(kind)
		}
	}
	return "SPAN_KIND_INTERNAL"
}

// ServiceGraphConnectionType returns the connection_type for service graph metrics.
// See: https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/connector/servicegraphconnector
func (s *Span) ServiceGraphConnectionType() string {
	switch s.Type {
	case EventTypeSQLClient, EventTypeRedisClient, EventTypeMongoClient, EventTypeCouchbaseClient, EventTypeMemcachedClient:
		return "database"
	case EventTypeKafkaClient, EventTypeMQTTClient, EventTypeNATSClient, EventTypeAMQPClient:
		return "messaging_system"
	case EventTypeHTTPClient:
		if s.SubType == HTTPSubtypeAWSSQS || s.SubType == HTTPSubtypeAWSSNS {
			return "messaging_system"
		}
		if s.SubType == HTTPSubtypeElasticsearch || s.SubType == HTTPSubtypeSQLPP {
			return "database"
		}
	}
	return ""
}

// dbSpanName follows the database span name convention:
// https://opentelemetry.io/docs/specs/semconv/database/database-spans/#name
func dbSpanName(operation, target, system string) string {
	switch {
	case operation != "" && target != "":
		return operation + " " + target
	case operation != "":
		return operation
	case target != "":
		return target
	default:
		return system
	}
}

func dbServerTarget(address string, port int) string {
	if address == "" || port == 0 {
		return ""
	}
	host := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// sqlppSpanName names a SQL++ span after its collection or bucket. Couchbase
// falls back to the server, as the other Couchbase spans do; any other SQL++
// server reports other_sql and follows the SQL spans, which never use it.
func sqlppSpanName(s *Span) string {
	target := cmp.Or(s.Route, s.DBNamespace)
	if target == "" && s.DBSystem == semconv.DBSystemNameCouchbase.Value.AsString() {
		target = dbServerTarget(HostAsServer(s), s.HostPort)
	}
	return dbSpanName(s.Method, target, s.DBSystem)
}

func elasticsearchSpanName(s *Span) string {
	target := cmp.Or(
		s.Elasticsearch.DBCollectionName,
		s.DBNamespace,
		dbServerTarget(HTTPClientServerAddr(s), s.HostPort),
	)
	return dbSpanName(s.Elasticsearch.DBOperationName, target, s.Elasticsearch.DBSystemName)
}

func awsTraceName(service, operation string) string {
	if operation == "" {
		return RPCSystemAWSAPI
	}
	return service + "." + operation
}

func (s *Span) TraceName() string {
	if s.OverrideTraceName != "" {
		return s.OverrideTraceName
	}
	switch s.Type {
	case EventTypeHTTP, EventTypeHTTPClient:
		if s.Type == EventTypeHTTP && s.SubType == HTTPSubtypeGraphQL && s.GraphQL != nil {
			if s.GraphQL.OperationType != "" {
				return s.GraphQL.OperationType
			} else {
				return "GraphQL Operation"
			}
		}
		if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeElasticsearch && s.Elasticsearch != nil {
			return elasticsearchSpanName(s)
		}

		if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSS3 && s.AWS != nil {
			return awsTraceName(awsServiceS3, s.AWS.S3.Method)
		}

		if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSQS && s.AWS != nil {
			return awsTraceName(awsServiceSQS, s.AWS.SQS.OperationName)
		}

		if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeAWSSNS && s.AWS != nil {
			return awsServiceSNS + "." + s.AWS.SNS.OperationName
		}

		if s.Type == EventTypeHTTPClient && s.SubType == HTTPSubtypeSQLPP {
			return sqlppSpanName(s)
		}

		if s.Type == EventTypeHTTPClient && IsGenAISubtype(s.SubType) && s.GenAI != nil {
			return s.genAISpanName()
		}

		if mcp := s.MCP(); mcp != nil {
			return mcp.SpanName()
		}

		if s.SubType == HTTPSubtypeJSONRPC && s.JSONRPC != nil {
			if s.JSONRPC.Method != "" {
				return s.JSONRPC.QualifiedMethod()
			}
			return "jsonrpc"
		}

		// Semconv prescribes "HTTP {route}" when the method is outside the
		// enum, so span.name stays bounded like http.request.method.
		name := s.Method
		if !IsKnownHTTPMethod(name) {
			name = "HTTP"
		}
		if s.Route != "" {
			name += " " + s.Route
		}
		return name
	case EventTypeGRPC, EventTypeGRPCClient:
		return grpcSpanName(s)
	case EventTypeSQLClient, EventTypeSQLServer:
		if s.Method != "" && s.DBQuerySummary != "" {
			return s.DBQuerySummary
		}
		collection := ""
		if s.Method != "" {
			collection = s.Path
		}
		return dbSpanName(s.Method, cmp.Or(collection, s.DBNamespace), dbSystemNameForSpan(s))
	case EventTypeRedisClient, EventTypeRedisServer, EventTypeMemcachedClient, EventTypeMemcachedServer:
		return dbSpanName(s.Method, "", dbSystemNameForSpan(s))
	case EventTypeKafkaClient, EventTypeKafkaServer, EventTypeMQTTClient, EventTypeMQTTServer, EventTypeNATSClient, EventTypeNATSServer, EventTypeAMQPClient:
		if s.Path == "" {
			return s.Method
		}
		return s.Method + " " + s.Path
	case EventTypeISO8583Client, EventTypeISO8583Server:
		return "ISO 8583 " + s.Method
	case EventTypeSunRPCClient, EventTypeSunRPCServer:
		if method := s.SunRPCMethodForExport(); method != "" {
			return method
		}
		return RPCSystemONCRPC
	case EventTypeMongoClient, EventTypeCouchbaseClient:
		return dbSpanName(s.Method, cmp.Or(s.Path, s.DBNamespace), dbSystemNameForSpan(s))
	case EventTypeManualSpan:
		return s.Method
	case EventTypeFailedConnect:
		return "CONNECT"
	case EventTypeDNS:
		if s.Path == "" {
			if s.Method == "" {
				return "DNS"
			}
			return s.Method
		}
		return s.Method + " " + s.Path
	case EventTypeAerospikeClient, EventTypeAerospikeServer:
		// The target is {namespace}.{set}, dropping any missing component.
		target := s.DBNamespace
		if s.Path != "" {
			if target != "" {
				target += "." + s.Path
			} else {
				target = s.Path
			}
		}
		return dbSpanName(s.Method, target, dbSystemNameForSpan(s))
	}
	return ""
}

func (s *Span) isHTTPOrGRPCClient() bool {
	return s.Type == EventTypeHTTPClient || s.Type == EventTypeGRPCClient
}

func (s *Span) isMetricsExportURL() bool {
	switch s.Type {
	case EventTypeGRPCClient:
		return strings.HasPrefix(s.Path, grpcMetricsDetectPattern)
	case EventTypeHTTPClient:
		return strings.HasSuffix(s.Path, metricsDetectPattern)
	default:
		return false
	}
}

func (s *Span) IsDNSSpan() bool {
	return s.Type == EventTypeDNS
}

// DNSAnswerList returns the addresses a DNS lookup resolved to, which the BPF
// side accumulates into Statement as a comma-separated list.
func (s *Span) DNSAnswerList() []string {
	if s.Statement == "" {
		return nil
	}

	return strings.Split(s.Statement, ",")
}

func (s *Span) isTracesExportURL() bool {
	switch s.Type {
	case EventTypeGRPCClient:
		return strings.HasPrefix(s.Path, grpcTracesDetectPattern)
	case EventTypeHTTPClient:
		return strings.HasSuffix(s.Path, tracesDetectPattern)
	default:
		return false
	}
}

func (s *Span) sendsOnDefaultGrpcOtelPort(defaultOtlpGRPCPort int) bool {
	otlpPort, ok := s.portFromEndpointEnvVar(envOTLPEndpoint)
	if ok {
		return otlpPort == s.HostPort
	}
	return s.HostPort == defaultOtlpGRPCPort
}

func (s *Span) sendsTracesOnGrpcOtelPort(defaultOtlpGRPCPort int) bool {
	otlpTracesProtocol, ok := s.Service.EnvVars[envOTLPTracesProtocol]
	if ok && otlpTracesProtocol != otlpGrpcProtocol {
		return false
	}
	otlpProtocol, ok := s.Service.EnvVars[envOTLPProtocol]
	if ok && otlpProtocol != otlpGrpcProtocol {
		return false
	}
	otlpTracesPort, ok := s.portFromEndpointEnvVar(envOTLPTracesEndpoint)
	if ok {
		return otlpTracesPort == s.HostPort
	}
	return s.sendsOnDefaultGrpcOtelPort(defaultOtlpGRPCPort)
}

func (s *Span) sendsMetricsOnOtelPort(defaultOtlpGRPCPort int) bool {
	switch s.Type {
	case EventTypeGRPCClient:
		return s.sendsMetricsOnGrpcOtelPort(defaultOtlpGRPCPort)
	default:
		return false
	}
}

func (s *Span) sendsTracesOnOtelPort(defaultOtlpGRPCPort int) bool {
	switch s.Type {
	case EventTypeGRPCClient:
		return s.sendsTracesOnGrpcOtelPort(defaultOtlpGRPCPort)
	default:
		return false
	}
}

// A single OTLP endpoint carries every signal, so a port match alone cannot tell
// which signal a span exports. Attributing an ambiguous export to both would
// suppress the one the SDK never sends, and nothing else would produce it.
func (s *Span) sendsOnlyMetricsOnOtelPort(defaultOtlpGRPCPort int) bool {
	return s.sendsMetricsOnOtelPort(defaultOtlpGRPCPort) && !s.sendsTracesOnOtelPort(defaultOtlpGRPCPort)
}

func (s *Span) sendsOnlyTracesOnOtelPort(defaultOtlpGRPCPort int) bool {
	return s.sendsTracesOnOtelPort(defaultOtlpGRPCPort) && !s.sendsMetricsOnOtelPort(defaultOtlpGRPCPort)
}

func (s *Span) sendsMetricsOnGrpcOtelPort(defaultOtlpGRPCPort int) bool {
	otlpMetricsProtocol, ok := s.Service.EnvVars[envOTLPMetricsProtocol]
	if ok && otlpMetricsProtocol != otlpGrpcProtocol {
		return false
	}
	otlpProtocol, ok := s.Service.EnvVars[envOTLPProtocol]
	if ok && otlpProtocol != otlpGrpcProtocol {
		return false
	}
	otlpMetricsPort, ok := s.portFromEndpointEnvVar(envOTLPMetricsEndpoint)
	if ok {
		return otlpMetricsPort == s.HostPort
	}
	return s.sendsOnDefaultGrpcOtelPort(defaultOtlpGRPCPort)
}

func (s *Span) portFromEndpointEnvVar(envVarName string) (int, bool) {
	endpoint, ok := s.Service.EnvVars[envVarName]
	if !ok {
		return 0, false
	}
	parsedURL, err := url.Parse(endpoint)
	if err != nil || parsedURL == nil {
		return 0, false
	}
	port, err := strconv.Atoi(parsedURL.Port())
	if err != nil {
		return 0, false
	}
	return port, true
}

func (s *Span) IsExportMetricsSpan(defaultOtlpGRPCPort int) bool {
	// check if it's a successful client call
	if !s.isHTTPOrGRPCClient() || (SpanStatusCode(s) != StatusCodeUnset) {
		return false
	}

	return s.isMetricsExportURL() || s.sendsOnlyMetricsOnOtelPort(defaultOtlpGRPCPort)
}

func (s *Span) IsExportTracesSpan(defaultOtlpGRPCPort int) bool {
	// check if it's a successful client call
	if !s.isHTTPOrGRPCClient() || (SpanStatusCode(s) != StatusCodeUnset) {
		return false
	}

	return s.isTracesExportURL() || s.sendsOnlyTracesOnOtelPort(defaultOtlpGRPCPort)
}

func (s *Span) IsSelfReferenceSpan() bool {
	return s.Peer == s.Host && (s.Service.UID.Namespace == s.OtherNamespace || s.OtherNamespace == "")
}

func (s *Span) DBSystemName() attribute.KeyValue {
	if s.Type == EventTypeSQLClient || s.Type == EventTypeSQLServer {
		switch s.SubType {
		case int(DBPostgres):
			return semconv.DBSystemNamePostgreSQL
		case int(DBMySQL):
			return semconv.DBSystemNameMySQL
		case int(DBMSSQL):
			return semconv.DBSystemNameMicrosoftSQLServer
		}
	}

	return semconv.DBSystemNameOtherSQL
}

func (s *Span) HasOriginalHost() bool {
	schemeHost := strings.Split(s.Statement, SchemeHostSeparator)
	return len(schemeHost) > 1 && schemeHost[1] != ""
}

// GenAIInputTokenCount returns the input token count and whether the provider reported it.
func (s *Span) GenAIInputTokenCount() (int, bool) {
	if s.GenAI == nil {
		return 0, false
	}

	if s.GenAI.OpenAI != nil {
		return s.GenAI.OpenAI.InputTokenCount()
	}

	if s.GenAI.Anthropic != nil {
		return s.GenAI.Anthropic.Output.Usage.InputTokenCount()
	}

	if s.GenAI.Gemini != nil {
		return s.GenAI.Gemini.Output.UsageMetadata.InputTokenCount()
	}

	if s.GenAI.Qwen != nil {
		return s.GenAI.Qwen.InputTokenCount()
	}

	if s.GenAI.Ollama != nil {
		return s.GenAI.Ollama.Usage.InputTokenCount()
	}

	if s.GenAI.Cohere != nil {
		return s.GenAI.Cohere.Usage.InputTokenCount()
	}

	if s.GenAI.OpenAICompatible != nil {
		return s.GenAI.OpenAICompatible.InputTokenCount()
	}

	if s.GenAI.Bedrock != nil {
		return s.GenAI.Bedrock.Output.InputTokenCount()
	}

	if s.GenAI.Embedding != nil {
		return s.GenAI.Embedding.InputTokenCount()
	}

	if s.GenAI.Rerank != nil {
		return s.GenAI.Rerank.Output.InputTokenCount()
	}

	if s.GenAI.Retrieval != nil {
		return s.GenAI.Retrieval.InputTokenCount()
	}

	return 0, false
}

// GenAIOutputTokenCount returns the output token count and whether the provider reported it.
func (s *Span) GenAIOutputTokenCount() (int, bool) {
	if s.GenAI == nil {
		return 0, false
	}

	if s.GenAI.OpenAI != nil {
		return s.GenAI.OpenAI.Usage.OutputTokenCount()
	}

	if s.GenAI.Anthropic != nil {
		return s.GenAI.Anthropic.Output.Usage.OutputTokenCount()
	}

	if s.GenAI.Gemini != nil {
		return s.GenAI.Gemini.Output.UsageMetadata.OutputTokenCount()
	}

	if s.GenAI.Qwen != nil {
		return s.GenAI.Qwen.Usage.OutputTokenCount()
	}

	if s.GenAI.Ollama != nil {
		return s.GenAI.Ollama.Usage.OutputTokenCount()
	}

	if s.GenAI.Cohere != nil {
		return s.GenAI.Cohere.Usage.OutputTokenCount()
	}

	if s.GenAI.OpenAICompatible != nil {
		return s.GenAI.OpenAICompatible.Usage.OutputTokenCount()
	}

	if s.GenAI.Bedrock != nil {
		return s.GenAI.Bedrock.Output.OutputTokenCount()
	}

	return 0, false
}

func (s *Span) genAISpanName() string {
	operation := s.GenAIOperationName()
	if operation == "" {
		operation = OtherOperationName
	}

	target := s.GenAIRequestModel()
	if s.GenAI.Retrieval != nil {
		target = s.GenAI.Retrieval.GetCollection()
	}

	if target == "" {
		return operation
	}
	return operation + " " + target
}

func (s *Span) GenAIOperationName() string {
	if s.GenAI == nil {
		return ""
	}
	if s.GenAI.OpenAI != nil {
		return s.GenAI.OpenAI.OperationName
	}
	if s.GenAI.Anthropic != nil {
		return s.GenAI.Anthropic.Output.Type
	}
	if s.GenAI.Gemini != nil {
		return s.GenAI.Gemini.OperationName()
	}
	if s.GenAI.Qwen != nil {
		return s.GenAI.Qwen.OperationName
	}
	if s.GenAI.Ollama != nil {
		return s.GenAI.Ollama.OperationName
	}
	if s.GenAI.Cohere != nil {
		return s.GenAI.Cohere.OperationName
	}
	if s.GenAI.OpenAICompatible != nil {
		return s.GenAI.OpenAICompatible.OperationName
	}
	if s.GenAI.Bedrock != nil {
		return InvokeModelOperationName
	}
	if s.GenAI.Embedding != nil {
		return s.GenAI.Embedding.OperationName()
	}
	if s.GenAI.Rerank != nil {
		return "rerank"
	}
	if s.GenAI.Retrieval != nil {
		return s.GenAI.Retrieval.OperationName()
	}
	return ""
}

// genAIProviderNames mirrors the gen_ai.provider.name enum in schemas/obi/groups/gen_ai/registry.yaml.
// A true value preserves the configured gateway name. Members added after OBI v1
// keep the historical "custom" fallback. A test checks both lists stay in sync.
var genAIProviderNames = map[string]bool{
	obiconv.GenAIProviderOpenAI: true, "gcp.gen_ai": true, "gcp.vertex_ai": true, obiconv.GenAIProviderGCPGemini: true,
	obiconv.GenAIProviderAnthropic: true, obiconv.GenAIProviderCohere: true, "azure.ai.inference": true, "azure.ai.openai": true,
	"ibm.watsonx.ai": true, obiconv.GenAIProviderAWSBedrock: true, "perplexity": true, "x_ai": true,
	"deepseek": true, "groq": true, "mistral_ai": true, attr.QwenProviderName: true, "voyage": true,
	"jina": true, "pinecone": true, "qdrant": true, "milvus": true, "zilliz": true,
	"chroma": true, "weaviate": true, "generic": true, obiconv.GenAIProviderOllama: true, "litellm": true,
	"vllm": true, "localai": true, "openrouter": true, "custom": true,
	"mistral": false, "moonshot_ai": false,
}

// openAICompatibleProviderName maps a configured gateway provider onto the
// attribute's value space. The name is free-form configuration and the
// attribute is a closed enum, so a gateway with no member reports as `custom`;
// the gateway itself stays identifiable through `server.address`.
func openAICompatibleProviderName(configured string) string {
	if genAIProviderNames[configured] {
		return configured
	}
	return "custom"
}

func (s *Span) GenAIProviderName() string {
	if s.GenAI == nil {
		return ""
	}
	if s.GenAI.OpenAI != nil {
		return obiconv.GenAIProviderOpenAI
	}
	if s.GenAI.Anthropic != nil {
		return obiconv.GenAIProviderAnthropic
	}
	if s.GenAI.Gemini != nil {
		return obiconv.GenAIProviderGCPGemini
	}
	if s.GenAI.Qwen != nil {
		return attr.QwenProviderName
	}
	if s.GenAI.Ollama != nil {
		return obiconv.GenAIProviderOllama
	}
	if s.GenAI.Cohere != nil {
		return obiconv.GenAIProviderCohere
	}
	if s.GenAI.OpenAICompatible != nil {
		return openAICompatibleProviderName(s.GenAI.OpenAICompatible.ProviderName)
	}
	if s.GenAI.Bedrock != nil {
		return obiconv.GenAIProviderAWSBedrock
	}
	if s.GenAI.Embedding != nil {
		return s.GenAI.Embedding.Provider
	}
	if s.GenAI.Rerank != nil {
		return s.GenAI.Rerank.Provider
	}
	if s.GenAI.Retrieval != nil {
		return s.GenAI.Retrieval.Provider
	}
	return ""
}

// GenAIFailed reports whether a GenAI provider returned an error in its
// response payload, which can happen inside a 2xx.
func (s *Span) GenAIFailed() bool {
	return s.GenAIErrorType() != ""
}

// GenAIErrorType returns the provider-reported error, mirroring the per-provider
// shapes the trace exporter reads. Providers that carry no error field yield "".
func (s *Span) GenAIErrorType() string {
	if s.GenAI == nil {
		return ""
	}

	for _, ai := range []*VendorOpenAI{s.GenAI.OpenAI, s.GenAI.Qwen, s.GenAI.OpenAICompatible} {
		if ai != nil && ai.Error.Type != "" {
			return ai.Error.Type
		}
	}
	if ai := s.GenAI.Anthropic; ai != nil && ai.Output.Error != nil {
		return ai.Output.Error.Type
	}
	if ai := s.GenAI.Gemini; ai != nil && ai.Output.Error != nil {
		return ai.Output.Error.Status
	}
	if ai := s.GenAI.Bedrock; ai != nil && ai.Output.ErrorType != "" {
		return ai.Output.ErrorType
	}
	if ai := s.GenAI.Rerank; ai != nil && ai.Output.Error != nil {
		return ai.Output.Error.Type
	}

	return ""
}

func (s *Span) GenAIRequestModel() string {
	if s.GenAI == nil {
		return ""
	}
	if s.GenAI.OpenAI != nil {
		return s.GenAI.OpenAI.Request.Model
	}
	if s.GenAI.Anthropic != nil {
		return s.GenAI.Anthropic.Input.Model
	}
	if s.GenAI.Gemini != nil {
		return s.GenAI.Gemini.Model
	}
	if s.GenAI.Qwen != nil {
		return s.GenAI.Qwen.Request.Model
	}
	if s.GenAI.Ollama != nil {
		return s.GenAI.Ollama.Request.Model
	}
	if s.GenAI.Cohere != nil {
		return s.GenAI.Cohere.Request.Model
	}
	if s.GenAI.OpenAICompatible != nil {
		return s.GenAI.OpenAICompatible.Request.Model
	}
	if s.GenAI.Bedrock != nil {
		return s.GenAI.Bedrock.Model
	}
	if s.GenAI.Embedding != nil {
		if s.GenAI.Embedding.Input.Model != "" {
			return s.GenAI.Embedding.Input.Model
		}
		return s.GenAI.Embedding.Model
	}
	if s.GenAI.Rerank != nil {
		return s.GenAI.Rerank.Input.Model
	}
	if s.GenAI.Retrieval != nil {
		return s.GenAI.Retrieval.Input.Model
	}
	return ""
}

func (s *Span) GenAIResponseModel() string {
	if s.GenAI == nil {
		return ""
	}
	if s.GenAI.OpenAI != nil {
		return s.GenAI.OpenAI.ResponseModel
	}
	if s.GenAI.Anthropic != nil {
		return s.GenAI.Anthropic.Output.Model
	}
	if s.GenAI.Gemini != nil {
		if s.GenAI.Gemini.Output.ModelVersion != "" {
			return s.GenAI.Gemini.Output.ModelVersion
		}
		return s.GenAI.Gemini.Model
	}
	if s.GenAI.Qwen != nil {
		if s.GenAI.Qwen.ResponseModel != "" {
			return s.GenAI.Qwen.ResponseModel
		}
		return s.GenAI.Qwen.Request.Model
	}
	if s.GenAI.Ollama != nil {
		if s.GenAI.Ollama.ResponseModel != "" {
			return s.GenAI.Ollama.ResponseModel
		}
		return s.GenAI.Ollama.Request.Model
	}
	if s.GenAI.Cohere != nil {
		return s.GenAI.Cohere.Request.Model
	}
	if s.GenAI.OpenAICompatible != nil {
		if s.GenAI.OpenAICompatible.ResponseModel != "" {
			return s.GenAI.OpenAICompatible.ResponseModel
		}
		return s.GenAI.OpenAICompatible.Request.Model
	}
	if s.GenAI.Bedrock != nil {
		return s.GenAI.Bedrock.Model
	}
	if s.GenAI.Embedding != nil {
		if s.GenAI.Embedding.Output.Model != "" {
			return s.GenAI.Embedding.Output.Model
		}
		return s.GenAI.Embedding.Model
	}
	if s.GenAI.Rerank != nil {
		if s.GenAI.Rerank.Output.Model != "" {
			return s.GenAI.Rerank.Output.Model
		}
		return s.GenAI.Rerank.Input.Model
	}
	if s.GenAI.Retrieval != nil {
		if s.GenAI.Retrieval.Output.Model != "" {
			return s.GenAI.Retrieval.Output.Model
		}
		return s.GenAI.Retrieval.Input.Model
	}
	return ""
}
