// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package beyla

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
)

// TestV1AliasesMatchEquivalentV2RuntimeSettings guards the behavior behind the
// documented v1 compatibility aliases. Both sides use Beyla's normal file
// layering path and the comparison is made on the resulting OBI runtime config.
func TestV1AliasesMatchEquivalentV2RuntimeSettings(t *testing.T) {
	const base = "trace_printer: text\ndiscovery:\n  instrument:\n    - open_ports: 443\n"
	const v1 = `rust:
  enabled: true
discovery:
  infer_service_namespace: true
ebpf:
  go_channel_links: false
  cgroup_fs_path: /sys/fs/cgroup
  payload_extraction:
    http:
      aws:
        s3: true
        sqs: true
        sns: false
      sqlpp:
        prepared_statements_cache_size: 77
      genai:
        cohere:
          enabled: true
metrics:
  features: [stats_tcp_resets]
  connection_info_ttl: 7m
  target_info:
    enabled: false
attributes:
  use_v2_selection: true
  sensitive_query_params:
    replacement: '[masked]'
  kubernetes:
    meta_cache_tls:
      ca_file: /etc/beyla/ca.crt
      cert_file: /etc/beyla/client.crt
      key_file: /etc/beyla/client.key
      server_name: metadata.example.test
cloud_metadata:
  detection_enabled: false
otel_metrics_export:
  exemplar_filter: always_on
otel_traces_export:
  http_request_phase_spans: false
filter:
  application_by_instrumentation:
    http:
      traces:
        service.name:
          match: checkout-*
`
	const v2 = `file_format: "1.0"
meter_provider:
  exemplar_filter: always_on
extensions:
  obi:
    version: "2.0"
    capture:
      runtimes:
        rust:
          enabled: true
        go:
          infer_service_namespace: true
          channel_links: false
      engine:
        cgroup_filesystem:
          path: /sys/fs/cgroup
      metrics:
        features: [stats_tcp_resets]
        target_info:
          enabled: false
      telemetry:
        metrics:
          connection_info_ttl: 7m
      attributes:
        select:
          application:
            include: ["service.name"]
      instrumentation:
        http:
          enabled:
            request_phase_spans: false
          query_parameters:
            redaction:
              replacement: '[masked]'
          filters:
            traces:
              service.name:
                match: checkout-*
          payload_extraction:
            enabled: [aws_s3, aws_sqs, cohere]
            sqlpp:
              prepared_statements_cache_size: 77
    enrich:
      enrichers:
        cloud:
          detection:
            enabled: false
        kubernetes:
          metadata_cache:
            tls:
              ca_file: /etc/beyla/ca.crt
              cert_file: /etc/beyla/client.crt
              key_file: /etc/beyla/client.key
              server_name: metadata.example.test
`

	v1OBI := loadParityRuntimeConfig(t, base, v1).AsOBI()
	v2OBI := loadParityRuntimeConfig(t, base, v2).AsOBI()
	comparisons := []struct {
		name string
		v1   any
		v2   any
	}{
		{"rust enabled", v1OBI.Rust.Enabled, v2OBI.Rust.Enabled},
		{"go namespace inference", v1OBI.Discovery.InferGoServiceNamespace, v2OBI.Discovery.InferGoServiceNamespace},
		{"go channel links", v1OBI.EBPF.DisableGoChannelLinks, v2OBI.EBPF.DisableGoChannelLinks},
		{"cgroup filesystem path", v1OBI.EBPF.CgroupFSPath, v2OBI.EBPF.CgroupFSPath},
		{"tcp resets feature", v1OBI.Metrics.Features.StatsTCPResets(), v2OBI.Metrics.Features.StatsTCPResets()},
		{"connection info ttl", v1OBI.OTELMetrics.ConnectionInfoTTL, v2OBI.OTELMetrics.ConnectionInfoTTL},
		{"prometheus connection info ttl", v1OBI.Prometheus.ConnectionInfoTTL, v2OBI.Prometheus.ConnectionInfoTTL},
		{"target info", v1OBI.Metrics.DisableTargetInfo, v2OBI.Metrics.DisableTargetInfo},
		{"sensitive query replacement", v1OBI.Attributes.SensitiveQueryParams.Replacement, v2OBI.Attributes.SensitiveQueryParams.Replacement},
		{"aws providers", v1OBI.EBPF.PayloadExtraction.HTTP.AWS, v2OBI.EBPF.PayloadExtraction.HTTP.AWS},
		{"sqlpp cache size", v1OBI.EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize, v2OBI.EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize},
		{"cohere enabled", v1OBI.EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled, v2OBI.EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled},
		{"cloud metadata detection", v1OBI.CloudMetadata.DetectionEnabled, v2OBI.CloudMetadata.DetectionEnabled},
		{"kubernetes metadata tls", v1OBI.Attributes.Kubernetes.MetaCacheTLS, v2OBI.Attributes.Kubernetes.MetaCacheTLS},
		{"application filters", v1OBI.Filters.ApplicationByInstrumentation[instrumentations.InstrumentationHTTP], v2OBI.Filters.ApplicationByInstrumentation[instrumentations.InstrumentationHTTP]},
		{"exemplar filter", v1OBI.OTELMetrics.ExemplarFilter, v2OBI.OTELMetrics.ExemplarFilter},
		{"http request phase spans", v1OBI.Traces.DisableHTTPRequestPhaseSpans, v2OBI.Traces.DisableHTTPRequestPhaseSpans},
	}
	for _, comparison := range comparisons {
		t.Run(comparison.name, func(t *testing.T) {
			require.Equal(t, comparison.v2, comparison.v1,
				"v1 alias and equivalent v2 setting must map to the same runtime value")
		})
	}
}

func TestV1ApplicationFilterAliasesMatchEquivalentV2AcrossProtocols(t *testing.T) {
	protocols := []string{"aerospike", "couchbase", "dns", "gpu", "grpc", "http", "kafka", "mongo", "redis", "sql"}
	var v1 strings.Builder
	v1.WriteString("filter:\n  application_by_instrumentation:\n")
	var v2 strings.Builder
	v2.WriteString(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      instrumentation:
`)
	for _, protocol := range protocols {
		fmt.Fprintf(&v1, `    %s:
      traces:
        service.name:
          match: %s-*
        http.route:
          not_match: /%s/private-*
      metrics:
        http.status_code:
          match: "5*"
        service.namespace:
          not_match: %s-internal
`, protocol, protocol, protocol, protocol)
		fmt.Fprintf(&v2, `        %s:
          filters:
            traces:
              service.name:
                match: %s-*
              http.route:
                not_match: /%s/private-*
            metrics:
              http.status_code:
                match: "5*"
              service.namespace:
                not_match: %s-internal
`, protocol, protocol, protocol, protocol)
	}
	base := "trace_printer: text\ndiscovery:\n  instrument:\n    - open_ports: 443\n"
	v1Config := loadParityRuntimeConfig(t, base, v1.String())
	v2Config := loadParityRuntimeConfig(t, base, v2.String())
	require.Equal(t, v2Config.AsOBI().Filters.ApplicationByInstrumentation,
		v1Config.AsOBI().Filters.ApplicationByInstrumentation,
		"each protocol/signal filter alias should map to the same runtime filter family")
}

func TestV1PayloadExtractorMappingsMatchEveryV2EnumToken(t *testing.T) {
	const base = "trace_printer: text\ndiscovery:\n  instrument:\n    - open_ports: 443\n"
	row := runtimeParityManifestRow(t, "capture.instrumentation.http.payload_extraction.enabled[]")
	tokens := make([]string, 0, len(row.ValueMappings))
	for token := range row.ValueMappings {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	for _, token := range tokens {
		t.Run(token, func(t *testing.T) {
			translated, ok := row.ValueTranslations[token].(bool)
			require.True(t, ok, "payload extractor flags must map to v1 boolean values")
			v1Doc := map[string]any{
				"trace_printer": "text",
				"discovery":     map[string]any{"instrument": []any{map[string]any{"open_ports": "443"}}},
			}
			for _, v1Path := range row.ValueMappings[token] {
				setRuntimeParityYAMLPath(v1Doc, v1Path, translated)
			}
			v2Doc := newRuntimeParityV2Doc()
			setRuntimeParityYAMLPath(v2Doc, "extensions.obi.capture.instrumentation.http.payload_extraction.enabled", []string{token})
			v1Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v1Doc))
			v2Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v2Doc))
			v1HTTP, v2HTTP := v1Config.AsOBI().EBPF.PayloadExtraction.HTTP, v2Config.AsOBI().EBPF.PayloadExtraction.HTTP
			require.Equal(t, v2HTTP, v1HTTP,
				"the v1 extractor flags listed for this enum token must have identical runtime behavior")
		})
	}
}

func TestV1MetricsFeatureMappingsMatchEveryV2EnumToken(t *testing.T) {
	const base = "trace_printer: text\ndiscovery:\n  instrument:\n    - open_ports: 443\n"
	row := runtimeParityManifestRow(t, "capture.metrics.features[]")
	tokens := make([]string, 0, len(row.ValueTranslations))
	for token := range row.ValueTranslations {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	for _, token := range tokens {
		t.Run(token, func(t *testing.T) {
			v1Feature, ok := row.ValueTranslations[token].(string)
			require.True(t, ok, "metric feature translation must be a v1 feature token")
			v1Features := []string{v1Feature}
			v2Features := []string{token}
			// OBI validates application_sizes as part of the application metric family.
			if token == "application_sizes" {
				v1Features = append(v1Features, "application_red")
				v2Features = append(v2Features, "application_red")
			}
			v1Doc := map[string]any{"trace_printer": "text", "metrics": map[string]any{"features": v1Features}}
			v2Doc := newRuntimeParityV2Doc()
			setRuntimeParityYAMLPath(v2Doc, "extensions.obi.capture.metrics.features", v2Features)
			v1Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v1Doc))
			v2Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v2Doc))
			require.Equal(t, v2Config.AsOBI().Metrics.Features, v1Config.AsOBI().Metrics.Features,
				"all v1 metric feature tokens should preserve their runtime mapping")
		})
	}
}

func TestV1NetworkStatsMappingsMatchEveryV2StatsToken(t *testing.T) {
	const base = "trace_printer: text\ndiscovery:\n  instrument:\n    - open_ports: 443\n"
	row := runtimeParityManifestRow(t, "capture.network.stats.features[]")
	tokens := append([]string(nil), row.EnumValues...)
	sort.Strings(tokens)
	statsMask := export.FeatureStats | export.FeatureStatsTCPResets
	for _, token := range tokens {
		t.Run(token, func(t *testing.T) {
			v1Feature, ok := row.ValueTranslations[token].(string)
			require.True(t, ok, "network stats translation must be a v1 feature token")
			v1Doc := map[string]any{"trace_printer": "text", "metrics": map[string]any{"features": []string{v1Feature}}}
			v2Doc := newRuntimeParityV2Doc()
			setRuntimeParityYAMLPath(v2Doc, "extensions.obi.capture.metrics.features", nil)
			setRuntimeParityYAMLPath(v2Doc, "extensions.obi.capture.network.stats.enabled", true)
			setRuntimeParityYAMLPath(v2Doc, "extensions.obi.capture.network.stats.features", []string{token})
			v1Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v1Doc))
			v2Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v2Doc))
			require.Equal(t, v2Config.AsOBI().Metrics.Features&statsMask,
				v1Config.AsOBI().Metrics.Features&statsMask,
				"every OBI network stats token must map to the equivalent Beyla metric feature")
		})
	}
}

func TestV1PolicyAndDirectionalRouteAliasesMatchEveryEnumToken(t *testing.T) {
	const base = "trace_printer: text\nnetwork:\n  enable: true\n  print_flows: true\n"
	for _, path := range []string{
		"capture.policy.default_action",
		"capture.policy.match_order",
		"capture.instrumentation.http.routes.incoming.unmatched",
		"capture.instrumentation.http.routes.incoming.ignore_mode",
		"capture.instrumentation.http.routes.outgoing.unmatched",
		"capture.instrumentation.http.routes.outgoing.ignore_mode",
	} {
		row := runtimeParityManifestRow(t, path)
		t.Run(path, func(t *testing.T) {
			tokens := make([]string, 0, len(row.ValueTranslations))
			for token := range row.ValueTranslations {
				tokens = append(tokens, token)
			}
			sort.Strings(tokens)
			for _, token := range tokens {
				t.Run(token, func(t *testing.T) {
					translated, ok := row.ValueTranslations[token].(string)
					require.True(t, ok, "policy and route values must map to v1 strings")
					v1Doc := map[string]any{"trace_printer": "text"}
					for _, v1Path := range row.ValueMappings[token] {
						setRuntimeParityYAMLPath(v1Doc, v1Path, translated)
					}
					v2Doc := newRuntimeParityV2Doc()
					setRuntimeParityYAMLPath(v2Doc, "extensions.obi."+row.Path, token)
					v1Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v1Doc))
					v2Config := loadParityRuntimeConfig(t, base, marshalRuntimeParityYAML(t, v2Doc))
					require.Equal(t, v2Config.AsOBI(), v1Config.AsOBI(),
						"each documented policy/route enum value must be accepted with equivalent runtime semantics")
				})
			}
		})
	}
}

func TestV1RuleActionAliasMatchesEveryEnumToken(t *testing.T) {
	const base = "trace_printer: text\nnetwork:\n  enable: true\n  print_flows: true\n"
	row := runtimeParityManifestRow(t, "capture.rules[].action")
	tokens := make([]string, 0, len(row.ValueTranslations))
	for token := range row.ValueTranslations {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	for _, token := range tokens {
		t.Run(token, func(t *testing.T) {
			translated, ok := row.ValueTranslations[token].(string)
			require.True(t, ok, "rule action must map to a v1 string")
			v1 := fmt.Sprintf(`discovery:
  capture_policy:
    default_action: exclude
  rules:
    - action: %s
      match:
        process:
          exe_path_glob: ["/bin/checkout"]
`, translated)
			v2 := fmt.Sprintf(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
      rules:
        - action: %s
          match:
            process:
              exe_path_glob: ["/bin/checkout"]
`, token)
			v1Config := loadParityRuntimeConfig(t, base, v1)
			v2Config := loadParityRuntimeConfig(t, base, v2)
			require.Equal(t, v2Config.AsOBI(), v1Config.AsOBI(),
				"every documented rule action must produce equivalent runtime selection")
		})
	}
}

type runtimeParityManifest struct {
	Rows []runtimeParityManifestEntry `json:"rows"`
}

type runtimeParityManifestEntry struct {
	Path              string              `json:"path"`
	EnumValues        []string            `json:"enum_values"`
	ValueMappings     map[string][]string `json:"value_mappings"`
	ValueTranslations map[string]any      `json:"value_translations"`
}

func runtimeParityManifestRow(t *testing.T, path string) runtimeParityManifestEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "obi-v2-v1-parity.json"))
	require.NoError(t, err)
	var manifest runtimeParityManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	for _, row := range manifest.Rows {
		if row.Path == path {
			return row
		}
	}
	require.FailNow(t, "missing runtime parity manifest row", path)
	return runtimeParityManifestEntry{}
}

func newRuntimeParityV2Doc() map[string]any {
	return map[string]any{
		"file_format": "1.0",
		"extensions": map[string]any{
			"obi": map[string]any{"version": "2.0"},
		},
	}
}

func setRuntimeParityYAMLPath(root map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	current := root
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

func marshalRuntimeParityYAML(t *testing.T, document map[string]any) string {
	t.Helper()
	data, err := yaml.Marshal(document)
	require.NoError(t, err)
	return string(data)
}

func TestV1RuleAndDirectionalRouteAliasesMatchEquivalentV2(t *testing.T) {
	const base = "trace_printer: text\n"
	const v1 = `discovery:
  capture_policy:
    default_action: exclude
    match_order: first_match_wins
    poll_interval: 7s
    min_process_age: 3s
  rules:
    - action: include
      name: go-services
      description: Go service rule
      match:
        process:
          open_ports: "8080"
          target_pids: [123]
          language_glob: [go]
          cmd_args_glob: ["--mode=*"]
          exe_path_glob: ["/usr/bin/app*"]
          containers_only: true
        kubernetes:
          namespace_glob: [shop-*]
          metadata_glob:
            k8s_pod_name: [checkout]
          pod_labels:
            team: [payments]
          pod_annotations:
            owner: [beyla]
      refine:
        exports:
          logs: false
          traces: true
          metrics: false
        exceptions:
          enabled: false
          go:
            panics: true
            formatted_errors: true
        group_job_spans: true
        http:
          routes:
            incoming:
              unmatched: path
              patterns: ["/rule/orders/{id}"]
              ignored_patterns: ["/rule/health"]
              ignore_mode: traces
              wildcard_char: "$"
              max_path_segment_cardinality: 19
            outgoing:
              unmatched: wildcard
              patterns: ["/rule/out/{id}"]
              ignored_patterns: ["/rule/out/health"]
              ignore_mode: metrics
              wildcard_char: "#"
              max_path_segment_cardinality: 23
routes:
  incoming:
    unmatched: path
    patterns: ["/orders/{id}"]
    ignored_patterns: ["/health"]
    ignore_mode: metrics
    wildcard_char: "$"
    max_path_segment_cardinality: 100
  outgoing:
    unmatched: wildcard
    patterns: ["/outgoing/{id}"]
    ignored_patterns: ["/outgoing/health"]
    ignore_mode: traces
    wildcard_char: "#"
    max_path_segment_cardinality: 120
`
	const v2 = `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
        match_order: first_match_wins
        poll_interval: 7s
        min_process_age: 3s
      rules:
        - action: include
          name: go-services
          description: Go service rule
          match:
            process:
              open_ports: "8080"
              target_pids: [123]
              language_glob: [go]
              cmd_args_glob: ["--mode=*"]
              exe_path_glob: ["/usr/bin/app*"]
              containers_only: true
            kubernetes:
              namespace_glob: [shop-*]
              metadata_glob:
                k8s_pod_name: [checkout]
              pod_labels:
                team: [payments]
              pod_annotations:
                owner: [beyla]
          refine:
            exports:
              logs: false
              traces: true
              metrics: false
            exceptions:
              enabled: false
              go:
                panics: true
                formatted_errors: true
            group_job_spans: true
            http:
              routes:
                incoming:
                  unmatched: path
                  patterns: ["/rule/orders/{id}"]
                  ignored_patterns: ["/rule/health"]
                  ignore_mode: traces
                  wildcard_char: "$"
                  max_path_segment_cardinality: 19
                outgoing:
                  unmatched: wildcard
                  patterns: ["/rule/out/{id}"]
                  ignored_patterns: ["/rule/out/health"]
                  ignore_mode: metrics
                  wildcard_char: "#"
                  max_path_segment_cardinality: 23
      instrumentation:
        http:
          routes:
            incoming:
              unmatched: path
              patterns: ["/orders/{id}"]
              ignored_patterns: ["/health"]
              ignore_mode: metrics
              wildcard_char: "$"
              max_path_segment_cardinality: 100
            outgoing:
              unmatched: wildcard
              patterns: ["/outgoing/{id}"]
              ignored_patterns: ["/outgoing/health"]
              ignore_mode: traces
              wildcard_char: "#"
              max_path_segment_cardinality: 120
`

	v1Config := loadParityRuntimeConfig(t, base, v1)
	v2Config := loadParityRuntimeConfig(t, base, v2)
	v1OBI, v2OBI := v1Config.AsOBI(), v2Config.AsOBI()
	require.Equal(t, v2OBI.Discovery.Instrument, v1OBI.Discovery.Instrument)
	require.Equal(t, v2OBI.Routes.Directional.Incoming, v1OBI.Routes.Directional.Incoming)
	require.Equal(t, v2OBI.Routes.Directional.Outgoing, v1OBI.Routes.Directional.Outgoing)
	require.Equal(t, v2OBI.Discovery.PollInterval, v1OBI.Discovery.PollInterval)
	require.Equal(t, v2OBI.Discovery.MinProcessAge, v1OBI.Discovery.MinProcessAge)
	v1Include, v1Exclude := v1Config.CriteriaUpdates().Current()
	v2Include, v2Exclude := v2Config.CriteriaUpdates().Current()
	require.Equal(t, v2Include, v1Include)
	require.Equal(t, v2Exclude, v1Exclude)
	require.Equal(t, v2Config.CriteriaUpdates().Sampler(), v1Config.CriteriaUpdates().Sampler())
}

func loadParityRuntimeConfig(t *testing.T, base, option string) *Config {
	t.Helper()
	cfg, _, err := loadConfigFiles([]ConfigFile{
		{Path: "common-base.yaml", Data: []byte(base)},
		{Path: "option.yaml", Data: []byte(option)},
	}, nil)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	return cfg
}
