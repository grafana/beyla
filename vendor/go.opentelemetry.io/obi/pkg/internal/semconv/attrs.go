// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package semconv holds telemetry constants OBI uses across packages that the
// pinned core OpenTelemetry Go semantic conventions no longer provide.
package semconv // import "go.opentelemetry.io/obi/pkg/internal/semconv"

import "go.opentelemetry.io/otel/attribute"

// GenAI moved to the separate semantic-conventions-genai registry in v1.42.
const (
	GenAIConversationIDKey           attribute.Key = "gen_ai.conversation.id"
	GenAIDataSourceIDKey             attribute.Key = "gen_ai.data_source.id"
	GenAIEmbeddingsDimensionCountKey attribute.Key = "gen_ai.embeddings.dimension.count"
	GenAIRequestChoiceCountKey       attribute.Key = "gen_ai.request.choice.count"
	GenAIRequestEncodingFormatsKey   attribute.Key = "gen_ai.request.encoding_formats"
	GenAIRequestFrequencyPenaltyKey  attribute.Key = "gen_ai.request.frequency_penalty"
	GenAIRequestMaxTokensKey         attribute.Key = "gen_ai.request.max_tokens"
	GenAIRequestPresencePenaltyKey   attribute.Key = "gen_ai.request.presence_penalty"
	GenAIRequestSeedKey              attribute.Key = "gen_ai.request.seed"
	GenAIRequestStopSequencesKey     attribute.Key = "gen_ai.request.stop_sequences"
	GenAIRequestTemperatureKey       attribute.Key = "gen_ai.request.temperature"
	GenAIRequestTopKKey              attribute.Key = "gen_ai.request.top_k"
	GenAIRequestTopPKey              attribute.Key = "gen_ai.request.top_p"
	GenAIResponseFinishReasonsKey    attribute.Key = "gen_ai.response.finish_reasons"
	GenAIResponseIDKey               attribute.Key = "gen_ai.response.id"
	GenAIUsageInputTokensKey         attribute.Key = "gen_ai.usage.input_tokens"
	GenAIUsageOutputTokensKey        attribute.Key = "gen_ai.usage.output_tokens"
)

const (
	GenAIProviderOpenAI     = "openai"
	GenAIProviderAnthropic  = "anthropic"
	GenAIProviderGCPGemini  = "gcp.gemini"
	GenAIProviderCohere     = "cohere"
	GenAIProviderAWSBedrock = "aws.bedrock"
	GenAIProviderOllama     = "ollama"
)

// OBI v1 retains the messaging.system values, including the historical SQS spelling.
const (
	MessagingSystemKafka  = "kafka"
	MessagingSystemAWSSNS = "aws.sns"
	MessagingSystemAWSSQS = "aws_sqs"
)
