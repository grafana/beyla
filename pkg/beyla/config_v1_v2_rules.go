// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package beyla

import (
	"errors"

	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/appolly/services"
)

// v1V2RuntimeAliases is the typed v1-facing surface for OBI v2 capture rules
// and HTTP route policies. Pointer fields preserve the distinction between an
// omitted value and an explicit zero value when a partial v2 document is made.
//
// Keep these aliases separate from discovery.instrument: that legacy field has
// existing semantics and must not silently become a v2 rule list.
type v1V2RuntimeAliases struct {
	Discovery v1V2AliasDiscovery `yaml:"discovery"`
	Routes    v1V2AliasRoutes    `yaml:"routes"`
	EBPF      v1V2AliasEBPF      `yaml:"ebpf"`
}

type v1V2AliasDiscovery struct {
	CapturePolicy *v1CapturePolicy `yaml:"capture_policy" env:"BEYLA_DISCOVERY_CAPTURE_POLICY"`
	Rules         *v1CaptureRules  `yaml:"rules" env:"BEYLA_DISCOVERY_RULES"`
}

type v1V2AliasRoutes struct {
	Incoming *v1HTTPRoutePolicy `yaml:"incoming" env:"BEYLA_ROUTES_INCOMING"`
	Outgoing *v1HTTPRoutePolicy `yaml:"outgoing" env:"BEYLA_ROUTES_OUTGOING"`
}

type v1V2AliasEBPF struct {
	LogEnricher v1V2AliasLogEnricher `yaml:"log_enricher"`
}

type v1V2AliasLogEnricher struct {
	Match *v1LogEnricherMatches `yaml:"match" env:"BEYLA_LOG_ENRICHER_MATCH"`
}

// v1LogEnricherMatches supports a YAML-text environment value while keeping
// omitted and explicitly empty selections distinct.
type v1LogEnricherMatches []v1RuleMatch

func (m *v1LogEnricherMatches) UnmarshalText(text []byte) error {
	return yaml.Unmarshal(text, m)
}

type v1CapturePolicy struct {
	DefaultAction *string `yaml:"default_action,omitempty"`
	MatchOrder    *string `yaml:"match_order,omitempty"`
	PollInterval  *string `yaml:"poll_interval,omitempty"`
	MinProcessAge *string `yaml:"min_process_age,omitempty"`
}

func (p *v1CapturePolicy) UnmarshalText(text []byte) error { return yaml.Unmarshal(text, p) }

type v1CaptureRule struct {
	Action      *string           `yaml:"action,omitempty"`
	Name        *string           `yaml:"name,omitempty"`
	Description *string           `yaml:"description,omitempty"`
	Match       *v1RuleMatch      `yaml:"match,omitempty"`
	Refine      *v1RuleRefinement `yaml:"refine,omitempty"`
}

// v1CaptureRules allows environment parsers to decode BEYLA_DISCOVERY_RULES
// as YAML text while retaining a pointer to distinguish an omitted list from
// an explicitly empty one.
type v1CaptureRules []v1CaptureRule

func (r *v1CaptureRules) UnmarshalText(text []byte) error {
	return yaml.Unmarshal(text, r)
}

type v1RuleMatch struct {
	Process    *v1RuleProcessMatch    `yaml:"process,omitempty"`
	Kubernetes *v1RuleKubernetesMatch `yaml:"kubernetes,omitempty"`
}

type v1RuleProcessMatch struct {
	OpenPorts      *services.IntEnum  `yaml:"open_ports,omitempty"`
	TargetPIDs     *[]uint32          `yaml:"target_pids,omitempty"`
	LanguageGlob   *[]string          `yaml:"language_glob,omitempty"`
	LanguageRegex  *string            `yaml:"language_regex,omitempty"`
	CmdArgsGlob    *[]string          `yaml:"cmd_args_glob,omitempty"`
	CmdArgsRegex   *string            `yaml:"cmd_args_regex,omitempty"`
	ExePathGlob    *[]string          `yaml:"exe_path_glob,omitempty"`
	ExePathRegex   *string            `yaml:"exe_path_regex,omitempty"`
	ContainersOnly *bool              `yaml:"containers_only,omitempty"`
	ExportsOTLP    *v1RuleExportsOTLP `yaml:"exports_otlp,omitempty"`
}

type v1RuleExportsOTLP struct {
	Port     *int    `yaml:"port,omitempty"`
	Protocol *string `yaml:"protocol,omitempty"`
}

type v1RuleKubernetesMatch struct {
	NamespaceGlob       *[]string            `yaml:"namespace_glob,omitempty"`
	NamespaceRegex      *string              `yaml:"namespace_regex,omitempty"`
	MetadataGlob        *map[string][]string `yaml:"metadata_glob,omitempty"`
	MetadataRegex       *map[string]string   `yaml:"metadata_regex,omitempty"`
	PodLabels           *map[string][]string `yaml:"pod_labels,omitempty"`
	PodLabelsRegex      *map[string]string   `yaml:"pod_labels_regex,omitempty"`
	PodAnnotations      *map[string][]string `yaml:"pod_annotations,omitempty"`
	PodAnnotationsRegex *map[string]string   `yaml:"pod_annotations_regex,omitempty"`
}

type v1RuleRefinement struct {
	Exceptions    *services.ExceptionsOverride `yaml:"exceptions,omitempty"`
	Exports       *v1RuleExportRefinement      `yaml:"exports,omitempty"`
	HTTP          *v1RuleHTTPRefinement        `yaml:"http,omitempty"`
	GroupJobSpans *bool                        `yaml:"group_job_spans,omitempty"`
}

type v1RuleExportRefinement struct {
	Logs    *bool `yaml:"logs,omitempty"`
	Traces  *bool `yaml:"traces,omitempty"`
	Metrics *bool `yaml:"metrics,omitempty"`
}

type v1RuleHTTPRefinement struct {
	Routes *v1RuleHTTPRoutes `yaml:"routes,omitempty"`
}

type v1RuleHTTPRoutes struct {
	Incoming *v1HTTPRoutePolicy `yaml:"incoming,omitempty"`
	Outgoing *v1HTTPRoutePolicy `yaml:"outgoing,omitempty"`
}

type v1HTTPRoutePolicy struct {
	Unmatched                 *services.RouteUnmatch    `yaml:"unmatched,omitempty"`
	Patterns                  *[]string                 `yaml:"patterns,omitempty"`
	IgnoredPatterns           *[]string                 `yaml:"ignored_patterns,omitempty"`
	IgnoreMode                *services.RouteIgnoreMode `yaml:"ignore_mode,omitempty"`
	WildcardChar              *string                   `yaml:"wildcard_char,omitempty"`
	MaxPathSegmentCardinality *int                      `yaml:"max_path_segment_cardinality,omitempty"`
}

func (p *v1HTTPRoutePolicy) UnmarshalText(text []byte) error { return yaml.Unmarshal(text, p) }

type v1V2AliasDocument struct {
	FileFormat string `yaml:"file_format"`
	Extensions struct {
		OBI struct {
			Correlation struct {
				LogTraceAnnotation struct {
					Enabled *bool                 `yaml:"enabled,omitempty"`
					Match   *v1LogEnricherMatches `yaml:"match,omitempty"`
				} `yaml:"log_trace_annotation,omitempty"`
			} `yaml:"correlation,omitempty"`
			Capture struct {
				Policy          *v1CapturePolicy `yaml:"policy,omitempty"`
				Rules           *v1CaptureRules  `yaml:"rules,omitempty"`
				Instrumentation struct {
					HTTP struct {
						Routes struct {
							Incoming *v1HTTPRoutePolicy `yaml:"incoming,omitempty"`
							Outgoing *v1HTTPRoutePolicy `yaml:"outgoing,omitempty"`
						} `yaml:"routes,omitempty"`
					} `yaml:"http,omitempty"`
				} `yaml:"instrumentation,omitempty"`
			} `yaml:"capture,omitempty"`
		} `yaml:"obi"`
	} `yaml:"extensions"`
}

func (a v1V2RuntimeAliases) empty() bool {
	return a.Discovery.CapturePolicy == nil && a.Discovery.Rules == nil &&
		a.Routes.Incoming == nil && a.Routes.Outgoing == nil &&
		a.EBPF.LogEnricher.Match == nil
}

func (a v1V2RuntimeAliases) needsV2Runtime() bool { return !a.empty() }

// v2Document serializes just the v1 v2-runtime aliases as a partial OBI v2
// document. Layering it over the existing runtime config preserves unrelated
// v1 settings and OBI defaults.
func (a v1V2RuntimeAliases) v2Document() ([]byte, error) {
	if a.empty() {
		return nil, errors.New("no v1 OBI v2 aliases to serialize")
	}
	doc := v1V2AliasDocument{FileFormat: "1.0"}
	if a.EBPF.LogEnricher.Match != nil {
		enabled := len(*a.EBPF.LogEnricher.Match) > 0
		doc.Extensions.OBI.Correlation.LogTraceAnnotation.Enabled = &enabled
		doc.Extensions.OBI.Correlation.LogTraceAnnotation.Match = a.EBPF.LogEnricher.Match
	}
	doc.Extensions.OBI.Capture.Policy = a.Discovery.CapturePolicy
	doc.Extensions.OBI.Capture.Rules = a.Discovery.Rules
	if a.Routes.Incoming != nil || a.Routes.Outgoing != nil {
		doc.Extensions.OBI.Capture.Instrumentation.HTTP.Routes.Incoming = a.Routes.Incoming
		doc.Extensions.OBI.Capture.Instrumentation.HTTP.Routes.Outgoing = a.Routes.Outgoing
	}
	return yaml.Marshal(doc)
}
