// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package beyla

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/cmd/obi/configbridge"
	"go.opentelemetry.io/obi/pkg/appolly/services"
)

func TestV1V2RuntimeAliasesLayerOverBase(t *testing.T) {
	trueValue := true
	pattern := "/orders/{id}"
	matchOrder := "last_match_wins"
	defaultAction := "exclude"
	policyUnmatched := services.UnmatchPath
	ignoreMetrics := services.IgnoreMetrics
	aliases := v1V2RuntimeAliases{}
	aliases.Discovery.CapturePolicy = &v1CapturePolicy{
		DefaultAction: &defaultAction,
		MatchOrder:    &matchOrder,
	}
	rules := v1CaptureRules{{
		Action: stringPtr("include"),
		Name:   stringPtr("orders"),
		Match: &v1RuleMatch{Process: &v1RuleProcessMatch{
			LanguageGlob: stringSlicePtr([]string{"go"}),
		}},
		Refine: &v1RuleRefinement{GroupJobSpans: &trueValue},
	}}
	aliases.Discovery.Rules = &rules
	aliases.Routes.Incoming = &v1HTTPRoutePolicy{
		Unmatched: &policyUnmatched,
		Patterns:  &[]string{pattern},
	}
	aliases.Routes.Outgoing = &v1HTTPRoutePolicy{
		IgnoreMode:      &ignoreMetrics,
		IgnoredPatterns: &[]string{"/health"},
	}

	require.True(t, aliases.needsV2Runtime())
	doc, err := aliases.v2Document()
	require.NoError(t, err)
	require.Contains(t, string(doc), "policy:")
	require.NotContains(t, string(doc), "instrument:")

	base, err := configbridge.LoadV2([]byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        poll_interval: 17s
`))
	require.NoError(t, err)
	got, err := configbridge.LayerV2(base, doc)
	require.NoError(t, err)
	require.Equal(t, 17*time.Second, got.Discovery.PollInterval, "partial alias document must preserve base values")
	require.Len(t, got.Discovery.Instrument, 1)
	require.True(t, got.Discovery.Instrument[0].Languages.IsSet())
	require.True(t, got.Discovery.Instrument[0].Languages.MatchString("go"))
	require.Equal(t, services.RouteUnmatch("path"), got.Routes.Directional.Incoming.Unmatch)
	require.Equal(t, []string{pattern}, got.Routes.Directional.Incoming.Patterns)
	require.Equal(t, services.IgnoreMetrics, got.Routes.Directional.Outgoing.IgnoredEvents)
	require.Equal(t, []string{"/health"}, got.Routes.Directional.Outgoing.IgnorePatterns)
	require.NotNil(t, got.Routes)
}

func TestV1V2RuntimeAliasesYAMLShape(t *testing.T) {
	var aliases v1V2RuntimeAliases
	err := yaml.Unmarshal([]byte(`discovery:
  rules:
    - action: include
      match:
        kubernetes:
          namespace_glob: [shop-*]
routes:
  outgoing:
    ignored_patterns: []
`), &aliases)
	require.NoError(t, err)
	require.True(t, aliases.needsV2Runtime())
	require.NotNil(t, aliases.Discovery.Rules)
	require.Equal(t, []string{"shop-*"}, *(*aliases.Discovery.Rules)[0].Match.Kubernetes.NamespaceGlob)
	require.NotNil(t, aliases.Routes.Outgoing.IgnoredPatterns)
	require.Empty(t, *aliases.Routes.Outgoing.IgnoredPatterns, "explicit empty lists must remain present")
}

func TestV1CaptureRulesUnmarshalText(t *testing.T) {
	var rules v1CaptureRules
	err := rules.UnmarshalText([]byte(`- action: include
  match:
    process:
      language_glob: [go]
`))
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.NotNil(t, rules[0].Match)
}

func TestV1LogEnricherMatchAliasMatchesOBIV2(t *testing.T) {
	const matches = `
- kubernetes:
    metadata_glob:
      k8s_namespace: ["prod-*", "stage-*"]
`
	v1, _, err := loadConfigFiles([]ConfigFile{{Path: "beyla.yaml", Data: []byte(`ebpf:
  log_enricher:
    match:
      - kubernetes:
          metadata_glob:
            k8s_namespace: ["prod-*", "stage-*"]
`)}}, map[string]string{})
	require.NoError(t, err)

	v2, _, err := LoadConfigFiles([]ConfigFile{{Path: "obi-v2.yaml", Data: []byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    correlation:
      log_trace_annotation:
        enabled: true
        match:
          - kubernetes:
              metadata_glob:
                k8s_namespace: ["prod-*", "stage-*"]
`)}})
	require.NoError(t, err)
	v1Runtime, v2Runtime := v1.AsOBI(), v2.AsOBI()
	require.Equal(t, v2Runtime.EBPF.LogEnricher.Services, v1Runtime.EBPF.LogEnricher.Services)
	require.Len(t, v1Runtime.EBPF.LogEnricher.Services, 1)
	namespace := v1Runtime.EBPF.LogEnricher.Services[0].Service[0].Metadata[services.AttrNamespace]
	require.NotNil(t, namespace)
	require.True(t, namespace.MatchString("prod-orders"))
	require.True(t, namespace.MatchString("stage-orders"), "metadata_glob values are OR alternatives")
	require.False(t, namespace.MatchString("dev-orders"))

	envConfig, _, err := loadConfigFiles(nil, map[string]string{
		"BEYLA_LOG_ENRICHER_MATCH": matches,
	})
	require.NoError(t, err)
	require.Equal(t, v2Runtime.EBPF.LogEnricher.Services, envConfig.AsOBI().EBPF.LogEnricher.Services)
}

func TestV1LogEnricherMatchCannotMixWithLegacyServices(t *testing.T) {
	_, _, err := LoadConfigFiles([]ConfigFile{{Path: "beyla.yaml", Data: []byte(`ebpf:
  log_enricher:
    services:
      - service:
          - exe_path: /bin/checkout
    match:
      - process:
          exe_path_glob: ["/bin/checkout"]
`)}})
	require.ErrorContains(t, err, "ebpf.log_enricher.match cannot be combined with legacy ebpf.log_enricher.services")
}

func TestV1LogEnricherMatchEmptyListDisablesAndOverridesEarlierFile(t *testing.T) {
	cfg, _, err := LoadConfigFiles([]ConfigFile{
		{Path: "first.yaml", Data: []byte(`ebpf:
  log_enricher:
    match:
      - process:
          exe_path_glob: ["/bin/checkout"]
`)},
		{Path: "second.yaml", Data: []byte(`ebpf:
  log_enricher:
    match: []
`)},
	})
	require.NoError(t, err)
	require.Empty(t, cfg.AsOBI().EBPF.LogEnricher.Services)
}

func TestPureOBIV2IgnoresBeylaLogEnricherMatchEnvironment(t *testing.T) {
	cfg, isV2, err := loadConfigFiles([]ConfigFile{{Path: "obi-v2.yaml", Data: []byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
`)}}, map[string]string{
		"BEYLA_LOG_ENRICHER_MATCH": "invalid YAML [",
	})
	require.NoError(t, err)
	require.True(t, isV2)
	require.Empty(t, cfg.AsOBI().EBPF.LogEnricher.Services)
}

func TestV1V2RuntimeAliasesEmpty(t *testing.T) {
	aliases := v1V2RuntimeAliases{}
	require.True(t, aliases.empty())
	require.False(t, aliases.needsV2Runtime())
	_, err := aliases.v2Document()
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "no v1"))
}

func stringPtr(s string) *string          { return &s }
func stringSlicePtr(s []string) *[]string { return &s }
