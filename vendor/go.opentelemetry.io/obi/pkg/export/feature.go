// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package export // import "go.opentelemetry.io/obi/pkg/export"

import (
	"cmp"
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
)

// DefaultConnectionInfoTTL is the retention period for observed connection-info edges.
const DefaultConnectionInfoTTL = 15 * time.Minute

// ConnectionInfoTTLOrDefault returns ttl when positive, otherwise the default retention period.
func ConnectionInfoTTLOrDefault(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return DefaultConnectionInfoTTL
	}
	return ttl
}

// Features is a bitmask of enabled metric features.
// Each Features value can contain data about a single feature or a combination of OR-ed features.
type Features maps.Bits

const (
	// FeatureEmpty is a special value that can be used to indicate that a feature list has been explicitly
	// set to an empty list (e.g. [] in YAML), as opposed to the undefined value, which would correspond to the
	// zero value.
	FeatureEmpty Features = 1 << iota
	FeatureNetwork
	FeatureNetworkFlowPackets
	FeatureStatsTCPRtt
	FeatureStatsTCPFailedConnections
	FeatureStatsTCPSuccessfulConnections
	FeatureStatsTCPRetransmits
	FeatureStatsTCPIo
	FeatureNetworkInterZone
	FeatureApplicationRED
	// FeatureApplicationSizes emits the HTTP request and response body size histograms.
	// The semantic conventions mark them Opt-In while the RED duration histograms are
	// Recommended, so they are a bit of their own. The "application" name keeps enabling
	// both, and "application_red" selects the RED metrics without them.
	FeatureApplicationSizes
	// FeatureSpanLegacy emits span metrics under the Grafana-convention
	// traces_spanmetrics_* names.
	//
	// Deprecated: use FeatureSpanOTel, which emits the traces_span_metrics_* names of
	// the OTel collector-contrib spanmetrics connector.
	FeatureSpanLegacy
	FeatureSpanOTel
	// FeatureSpanSizes emits the request and response size counters of the same
	// Grafana-convention traces_spanmetrics_* family as FeatureSpanLegacy.
	//
	// Deprecated: there is no OTel-named equivalent; the semantic-convention
	// http.server.request.body.size and http.server.response.body.size metrics are the
	// closest replacement, but they are HTTP-specific and not keyed by span.
	FeatureSpanSizes
	FeatureGraph
	FeatureApplicationRuntime
	FeatureEBPF
	FeatureConnectionInfo
	FeatureStatsTCPResets
	// FeatureAll preserves the legacy all-features behavior while keeping the Config v2-only
	// features opt-in.
	FeatureAll = Features(^uint(0)) &^ (FeatureConnectionInfo | FeatureStatsTCPResets)
)

// FeatureStats enables all stat metrics, including TCP IO.
// Note: FeatureStatsTCPIo runs a probe on every send and receive call
// (map lookups and an atomic add per call, no ring buffer event), more often than the other
// stat metrics, which fire on close, failure, or retransmit.
// If overhead is a concern, enable the lower-frequency metrics individually and opt into stats_tcp_io explicitly.
const FeatureStats = FeatureStatsTCPRtt | FeatureStatsTCPFailedConnections | FeatureStatsTCPRetransmits | FeatureStatsTCPIo | FeatureStatsTCPSuccessfulConnections

// v2OnlyFeatures are selectable only from Config v2. They stay out of FeatureMapper so the
// frozen v1 feature names do not change, and out of FeatureStats so the "stats" aggregate
// keeps its v1 meaning.
var v2OnlyFeatures = []struct {
	name    string
	feature Features
}{
	{name: "application_service_graph_connection_info", feature: FeatureConnectionInfo},
	{name: "stats_tcp_resets", feature: FeatureStatsTCPResets},
}

// FeatureMapper stays public so any extension package can add and remove feature
// definitions before loading them.
var FeatureMapper = map[string]Features{
	"stats":                            FeatureStats,
	"stats_tcp_rtt":                    FeatureStatsTCPRtt,
	"stats_tcp_failed_connections":     FeatureStatsTCPFailedConnections,
	"stats_tcp_retransmits":            FeatureStatsTCPRetransmits,
	"stats_tcp_io":                     FeatureStatsTCPIo,
	"stats_tcp_successful_connections": FeatureStatsTCPSuccessfulConnections,
	"network":                          FeatureNetwork,
	"network_inter_zone":               FeatureNetworkInterZone,
	"network_flow_packets":             FeatureNetworkFlowPackets,
	"application":                      FeatureApplicationRED | FeatureApplicationSizes,
	"application_red":                  FeatureApplicationRED,
	"application_sizes":                FeatureApplicationSizes,
	"application_span":                 FeatureSpanLegacy,
	"application_span_otel":            FeatureSpanOTel,
	"application_span_sizes":           FeatureSpanSizes,
	"application_service_graph":        FeatureGraph,
	"application_runtime":              FeatureApplicationRuntime,
	"ebpf":                             FeatureEBPF,
	"all":                              FeatureAll,
	"*":                                FeatureAll,
}

// deprecatedFeatures maps each deprecated feature name to the feature that supersedes it.
// An empty replacement means the feature is going away without a direct equivalent.
// The names keep working; they are reported at startup and flagged as deprecated in the
// generated JSON schema and configuration reference.
var deprecatedFeatures = map[string]string{
	"application_span":       "application_span_otel",
	"application_span_sizes": "",
}

// DeprecatedFeature is a deprecated feature name together with the feature that
// supersedes it. Replacement is empty when there is no direct equivalent.
type DeprecatedFeature struct {
	Name        string
	Replacement string
}

// deprecatedFeatureNames returns the deprecated feature names, sorted.
func deprecatedFeatureNames() []string {
	names := make([]string, 0, len(deprecatedFeatures))
	for name := range deprecatedFeatures {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// DeprecatedEnabled returns the deprecated features enabled in f, sorted by name.
func (f Features) DeprecatedEnabled() []DeprecatedFeature {
	enabled := make([]DeprecatedFeature, 0, len(deprecatedFeatures))
	for _, name := range deprecatedFeatureNames() {
		if f.any(FeatureMapper[name]) {
			enabled = append(enabled, DeprecatedFeature{Name: name, Replacement: deprecatedFeatures[name]})
		}
	}
	return enabled
}

// deprecatedSchemaDescription documents each deprecated value and its replacement, so the
// generated schema and configuration reference name the migration target directly.
func deprecatedSchemaDescription() string {
	migrations := make([]string, 0, len(deprecatedFeatures))
	for _, name := range deprecatedFeatureNames() {
		if replacement := deprecatedFeatures[name]; replacement != "" {
			migrations = append(migrations, fmt.Sprintf("%s (use %s)", name, replacement))
			continue
		}
		migrations = append(migrations, name+" (no direct replacement)")
	}
	return "Deprecated feature names, kept for backwards compatibility: " +
		strings.Join(migrations, ", ") + "."
}

func (Features) JSONSchema() *jsonschema.Schema {
	names := validFeatureNames()
	supported := make([]any, 0, len(names)+1)
	deprecated := make([]any, 0, len(deprecatedFeatures))
	for _, name := range names {
		if _, ok := deprecatedFeatures[name]; ok {
			deprecated = append(deprecated, name)
			continue
		}
		supported = append(supported, name)
	}
	supported = append(supported, "*")
	return &jsonschema.Schema{
		Type: "array",
		Items: &jsonschema.Schema{
			OneOf: []*jsonschema.Schema{
				{
					Type: "string",
					Enum: supported,
				},
				{
					Type:        "string",
					Enum:        deprecated,
					Deprecated:  true,
					Description: deprecatedSchemaDescription(),
				},
			},
		},
		Description: "List of metric features to enable.",
	}
}

// AppO11yFeatures is a bitmask of all metrics that are enabled by default for Application RED
// It can be overridden by extension packages
var AppO11yFeatures = FeatureApplicationRED |
	FeatureApplicationSizes |
	FeatureSpanLegacy |
	FeatureSpanOTel |
	FeatureSpanSizes |
	FeatureGraph

func validFeatureNames() []string {
	names := make([]string, 0, len(FeatureMapper))
	for name := range FeatureMapper {
		if name == "*" {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Names returns the enabled feature names: aggregate names (e.g. "all", "stats")
// when all of their bits are enabled, then the remaining single-bit names in declaration order.
func (f Features) Names() []string {
	singles := make([]string, 0, len(FeatureMapper))
	aggregates := make([]string, 0, len(FeatureMapper))
	for name, feature := range FeatureMapper {
		// FeatureAll is emitted under its "all" alias
		if name == "*" {
			continue
		}
		if bits.OnesCount(uint(feature)) == 1 {
			singles = append(singles, name)
		} else {
			aggregates = append(aggregates, name)
		}
	}
	// widest aggregate first, so "all" wins over "stats" when both apply
	slices.SortFunc(aggregates, func(a, b string) int {
		return bits.OnesCount(uint(FeatureMapper[b])) - bits.OnesCount(uint(FeatureMapper[a]))
	})
	slices.SortFunc(singles, func(a, b string) int {
		return cmp.Compare(FeatureMapper[a], FeatureMapper[b])
	})

	names := make([]string, 0, len(singles))
	remaining := f
	for _, name := range slices.Concat(aggregates, singles) {
		feature := FeatureMapper[name]
		if remaining.has(feature) {
			names = append(names, name)
			remaining = Features(maps.Bits(remaining) &^ maps.Bits(feature))
		}
	}
	for _, v2 := range v2OnlyFeatures {
		if remaining.has(v2.feature) {
			names = append(names, v2.name)
		}
	}
	return names
}

// MarshalYAML renders the bitmask as the list of enabled feature names, so a logged
// configuration shows the same values that can be written in the YAML.
func (f Features) MarshalYAML() (any, error) {
	if f.Undefined() {
		return nil, nil
	}
	// an empty sequence, in opposition of "null" in the undefined case
	node := yaml.Node{Kind: yaml.SequenceNode}
	for _, name := range f.Names() {
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name})
	}
	return node, nil
}

// LoadFeatures parses metric feature names. An empty list returns FeatureEmpty.
// Names are trimmed and blank ones skipped; an unknown name returns an error.
// Unlike LoadV2Features, v2-only features count as unknown.
func LoadFeatures(features []string) (Features, error) {
	return loadFeatures(features, false)
}

// LoadV2Features loads Config v2 metric features, including v2-only opt-ins.
func LoadV2Features(features []string) (Features, error) {
	return loadFeatures(features, true)
}

func loadFeatures(features []string, allowV2 bool) (Features, error) {
	if len(features) == 0 {
		return FeatureEmpty, nil
	}
	// convert the public data type to the internal representation
	feats := Features(0)
	validNames := validFeatureNames()
	if allowV2 {
		for _, v2 := range v2OnlyFeatures {
			validNames = append(validNames, v2.name)
		}
	}
	for _, f := range features {
		name := strings.TrimSpace(f)
		if name == "" {
			continue
		}
		feature, ok := FeatureMapper[name]
		if !ok && allowV2 {
			feature, ok = v2OnlyFeature(name)
		}
		if !ok {
			return Features(0), fmt.Errorf("unknown metrics feature %q (valid features: %s)",
				name, strings.Join(validNames, ", "))
		}
		feats |= feature
	}
	return feats, nil
}

func v2OnlyFeature(name string) (Features, bool) {
	for _, v2 := range v2OnlyFeatures {
		if v2.name == name {
			return v2.feature, true
		}
	}
	return 0, false
}

func (f Features) has(feature Features) bool {
	return maps.Bits(f).Has(maps.Bits(feature))
}

func (f Features) any(feature Features) bool {
	return maps.Bits(f).Any(maps.Bits(feature))
}

func (f *Features) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.SequenceNode {
		return fmt.Errorf("feature: unexpected YAML node kind %v", value.Kind)
	}
	features := make([]string, 0, len(value.Content))
	for i, item := range value.Content {
		if item.Kind != yaml.ScalarNode {
			return fmt.Errorf("feature[%d]: unexpected YAML node kind %v (%v)",
				i, item.Kind, item.Value)
		}
		features = append(features, item.Value)
	}
	feats, err := LoadFeatures(features)
	if err != nil {
		return err
	}
	*f = feats
	return nil
}

func (f *Features) UnmarshalText(text []byte) error {
	feats, err := LoadFeatures(strings.Split(string(text), ","))
	if err != nil {
		return err
	}
	*f = feats
	return nil
}

// Undefined reports whether no feature list was given (the zero value).
func (f Features) Undefined() bool {
	return f == 0
}

// Empty reports whether the feature list was explicitly set to empty. See
// FeatureEmpty.
func (f Features) Empty() bool {
	return f == FeatureEmpty
}

func (f Features) AnyAppO11yMetric() bool {
	return f.any(AppO11yFeatures | FeatureApplicationRuntime | FeatureConnectionInfo)
}

func (f Features) SpanMetrics() bool {
	return f.any(FeatureSpanLegacy | FeatureSpanOTel)
}

func (f Features) AnySpanMetrics() bool {
	return f.any(FeatureSpanLegacy | FeatureSpanOTel | FeatureSpanSizes)
}

func (f Features) AnyNetwork() bool {
	return f.any(FeatureNetwork | FeatureNetworkInterZone | FeatureNetworkFlowPackets)
}

func (f Features) AppOrSpan() bool {
	return f.any(FeatureApplicationRED |
		FeatureApplicationSizes |
		FeatureSpanSizes |
		FeatureApplicationRuntime |
		FeatureSpanLegacy |
		FeatureSpanOTel)
}

// LegacySpanMetrics reports whether FeatureSpanLegacy is enabled.
//
// Deprecated: kept only to keep emitting traces_spanmetrics_* while FeatureSpanLegacy
// still exists.
func (f Features) LegacySpanMetrics() bool {
	return f.any(FeatureSpanLegacy)
}

func (f Features) ServiceGraph() bool {
	return f.any(FeatureGraph)
}

func (f Features) ConnectionInfo() bool {
	return f.any(FeatureConnectionInfo)
}

// ServiceTopology reports whether service-graph or connection-info metrics are enabled.
func (f Features) ServiceTopology() bool {
	return f.ServiceGraph() || f.ConnectionInfo()
}

func (f Features) AppRuntime() bool {
	return f.any(FeatureApplicationRuntime)
}

func (f Features) AppRED() bool {
	return f.any(FeatureApplicationRED)
}

// AppSizes reports whether the HTTP body size histograms are enabled. They are emitted
// from the HTTP application metrics pipeline, so AppRED must be enabled as well.
func (f Features) AppSizes() bool {
	return f.any(FeatureApplicationSizes)
}

func (f Features) SpanSizes() bool {
	return f.any(FeatureSpanSizes)
}

func (f Features) NetworkBytes() bool {
	return f.any(FeatureNetwork)
}

func (f Features) NetworkFlowPackets() bool {
	return f.any(FeatureNetworkFlowPackets)
}

func (f Features) StatMetrics() bool {
	return f.any(FeatureStats | FeatureStatsTCPResets)
}

func (f Features) StatsTCPRtt() bool {
	return f.any(FeatureStatsTCPRtt)
}

func (f Features) StatsTCPFailedConnections() bool {
	return f.any(FeatureStatsTCPFailedConnections)
}

func (f Features) StatsTCPSuccessfulConnections() bool {
	return f.any(FeatureStatsTCPSuccessfulConnections)
}

func (f Features) StatsTCPRetransmits() bool {
	return f.any(FeatureStatsTCPRetransmits)
}

func (f Features) StatsTCPIo() bool {
	return f.any(FeatureStatsTCPIo)
}

func (f Features) StatsTCPResets() bool {
	return f.any(FeatureStatsTCPResets)
}

func (f Features) NetworkInterZone() bool {
	return f.any(FeatureNetworkInterZone)
}

func (f Features) BPF() bool {
	return f.any(FeatureEBPF)
}

// InvalidSpanMetricsConfig is used to make sure that you can't define both legacy and OTEL span metrics at the same time.
// It returns false when FeatureAll is set (e.g. via "*" or "all"), because the user didn't explicitly
// pick both conflicting formats. In that case, the caller should resolve the conflict automatically.
func (f Features) InvalidSpanMetricsConfig() bool {
	return f.has(FeatureSpanLegacy|FeatureSpanOTel) && !f.has(FeatureAll)
}

// ResolveSpanMetricsConflict checks if both span metric formats are enabled (e.g. via "*" or "all")
// and resolves the conflict by disabling the legacy format in favor of OTel.
// Returns true if a resolution was applied.
func (f *Features) ResolveSpanMetricsConflict() bool {
	if f.has(FeatureSpanLegacy | FeatureSpanOTel) {
		*f = Features(maps.Bits(*f) &^ maps.Bits(FeatureSpanLegacy))
		return true
	}
	return false
}
