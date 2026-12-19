// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package instrumentations // import "go.opentelemetry.io/obi/pkg/export/instrumentations"

import "slices"

type Instrumentation string

const (
	InstrumentationALL       Instrumentation = "*"
	InstrumentationHTTP      Instrumentation = "http"
	InstrumentationGRPC      Instrumentation = "grpc"
	InstrumentationSQL       Instrumentation = "sql"
	InstrumentationRedis     Instrumentation = "redis"
	InstrumentationKafka     Instrumentation = "kafka"
	InstrumentationMQTT      Instrumentation = "mqtt"
	InstrumentationNATS      Instrumentation = "nats"
	InstrumentationAMQP      Instrumentation = "amqp"
	InstrumentationGPU       Instrumentation = "gpu"
	InstrumentationMongo     Instrumentation = "mongo"
	InstrumentationDNS       Instrumentation = "dns"
	InstrumentationCouchbase Instrumentation = "couchbase"
	InstrumentationGenAI     Instrumentation = "genai"
	InstrumentationMemcached Instrumentation = "memcached"
	InstrumentationSunRPC    Instrumentation = "sunrpc"
	InstrumentationAerospike Instrumentation = "aerospike"
	InstrumentationISO8583   Instrumentation = "iso8583"
	// Traces export selectively enables only some instrumentations by
	// default. If you add a new instrumentation type, make sure you
	// update the TracesConfig accordingly. Metrics do ALL == "*".
)

type InstrumentationSelection uint64

const (
	flagAll  = 0xFFFFFFFF_FFFFFFFF
	flagHTTP = InstrumentationSelection(1 << iota)
	flagGRPC
	flagSQL
	flagRedis
	flagKafka
	flagMQTT
	flagNATS
	flagAMQP
	flagGPU
	flagMongo
	flagDNS
	flagCouchbase
	flagGenAI
	flagMemcached
	flagSunRPC
	flagAerospike
	flagISO8583
)

func instrumentationToFlag(str Instrumentation) InstrumentationSelection {
	switch str {
	case InstrumentationALL:
		return flagAll
	case InstrumentationHTTP:
		return flagHTTP
	case InstrumentationGRPC:
		return flagGRPC
	case InstrumentationSQL:
		return flagSQL
	case InstrumentationRedis:
		return flagRedis
	case InstrumentationKafka:
		return flagKafka
	case InstrumentationMQTT:
		return flagMQTT
	case InstrumentationNATS:
		return flagNATS
	case InstrumentationAMQP:
		return flagAMQP
	case InstrumentationGPU:
		return flagGPU
	case InstrumentationMongo:
		return flagMongo
	case InstrumentationDNS:
		return flagDNS
	case InstrumentationCouchbase:
		return flagCouchbase
	case InstrumentationGenAI:
		return flagGenAI
	case InstrumentationMemcached:
		return flagMemcached
	case InstrumentationSunRPC:
		return flagSunRPC
	case InstrumentationAerospike:
		return flagAerospike
	case InstrumentationISO8583:
		return flagISO8583
	}
	return 0
}

// NewInstrumentationSelection combines the given names into one selection.
// "*" enables all instrumentations, an empty list enables none, and unknown
// names add nothing.
func NewInstrumentationSelection(instrumentations []Instrumentation) InstrumentationSelection {
	selection := InstrumentationSelection(0)
	for _, i := range instrumentations {
		selection |= instrumentationToFlag(i)
	}

	return selection
}

// NewMetricInstrumentationSelection keeps ISO 8583 opt-in for the default metrics wildcard.
func NewMetricInstrumentationSelection(protocols []Instrumentation) InstrumentationSelection {
	selected := NewInstrumentationSelection(protocols)
	if !slices.Contains(protocols, InstrumentationISO8583) {
		selected &^= flagISO8583
	}
	return selected
}

// Enabled reports whether the instrumentation is part of the selection. For
// InstrumentationALL, it reports whether all supported instrumentations are enabled.
func (s InstrumentationSelection) Enabled(instrumentation Instrumentation) bool {
	flag := instrumentationToFlag(instrumentation)
	if instrumentation == InstrumentationALL {
		return s == flag
	}
	return flag != 0 && s&flag != 0
}

func (s InstrumentationSelection) HTTPEnabled() bool {
	return s&flagHTTP != 0
}

func (s InstrumentationSelection) GRPCEnabled() bool {
	return s&flagGRPC != 0
}

func (s InstrumentationSelection) SQLEnabled() bool {
	return s&flagSQL != 0
}

func (s InstrumentationSelection) RedisEnabled() bool {
	return s&flagRedis != 0
}

// DBEnabled reports whether any database protocol is enabled.
func (s InstrumentationSelection) DBEnabled() bool {
	return s.SQLEnabled() || s.RedisEnabled() || s.MongoEnabled() || s.CouchbaseEnabled() || s.MemcachedEnabled() || s.AerospikeEnabled()
}

func (s InstrumentationSelection) KafkaEnabled() bool {
	return s&flagKafka != 0
}

func (s InstrumentationSelection) MQTTEnabled() bool {
	return s&flagMQTT != 0
}

func (s InstrumentationSelection) NATSEnabled() bool {
	return s&flagNATS != 0
}

func (s InstrumentationSelection) AMQPEnabled() bool {
	return s&flagAMQP != 0
}

// MQEnabled reports whether any messaging protocol is enabled.
func (s InstrumentationSelection) MQEnabled() bool {
	return s.KafkaEnabled() || s.MQTTEnabled() || s.NATSEnabled() || s.AMQPEnabled()
}

func (s InstrumentationSelection) GPUEnabled() bool {
	return s&flagGPU != 0
}

func (s InstrumentationSelection) MongoEnabled() bool {
	return s&flagMongo != 0
}

func (s InstrumentationSelection) CouchbaseEnabled() bool {
	return s&flagCouchbase != 0
}

func (s InstrumentationSelection) MemcachedEnabled() bool {
	return s&flagMemcached != 0
}

func (s InstrumentationSelection) DNSEnabled() bool {
	return s&flagDNS != 0
}

func (s InstrumentationSelection) GenAIEnabled() bool {
	return s&flagGenAI != 0
}

func (s InstrumentationSelection) SunRPCEnabled() bool {
	return s&flagSunRPC != 0
}

func (s InstrumentationSelection) AerospikeEnabled() bool {
	return s&flagAerospike != 0
}

func (s InstrumentationSelection) ISO8583Enabled() bool {
	return s&flagISO8583 != 0
}
