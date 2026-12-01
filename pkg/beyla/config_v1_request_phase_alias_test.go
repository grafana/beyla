// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package beyla

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPRequestPhaseSpansV1AliasDefaultAndYAML(t *testing.T) {
	cfg, err := LoadConfig(nil)
	require.NoError(t, err)
	require.False(t, cfg.AsOBI().Traces.DisableHTTPRequestPhaseSpans,
		"omitting the positive alias must preserve OBI's enabled-by-default behavior")

	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "enabled", false: "disabled"}[enabled], func(t *testing.T) {
			data := "otel_traces_export:\n  http_request_phase_spans: " + map[bool]string{true: "true", false: "false"}[enabled] + "\n"
			loaded, err := LoadConfig(strings.NewReader(data))
			require.NoError(t, err)
			require.Equal(t, !enabled, loaded.AsOBI().Traces.DisableHTTPRequestPhaseSpans)
		})
	}
}

func TestHTTPRequestPhaseSpansV1AliasEnvironment(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "enabled", false: "disabled"}[enabled], func(t *testing.T) {
			loaded, _, err := loadConfigFiles(nil, map[string]string{
				"BEYLA_HTTP_REQUEST_PHASE_SPANS": map[bool]string{true: "true", false: "false"}[enabled],
			})
			require.NoError(t, err)
			require.Equal(t, !enabled, loaded.AsOBI().Traces.DisableHTTPRequestPhaseSpans)
		})
	}
}

func TestHTTPRequestPhaseSpansV1AliasIsInGeneratedSchema(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "config-schema.json"))
	require.NoError(t, err)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(data, &schema))

	property := requestPhaseSchemaAtPath(schema, "otel_traces_export", "http_request_phase_spans")
	require.NotNil(t, property, "the v1 alias must be visible in the generated public schema")
	require.Equal(t, "boolean", property["type"])
	require.Equal(t, "BEYLA_HTTP_REQUEST_PHASE_SPANS", property["x-env-var"])
}

func requestPhaseSchemaAtPath(root map[string]any, path ...string) map[string]any {
	current := root
	for _, part := range path {
		current = requestPhaseResolveSchemaRef(root, current)
		properties, ok := current["properties"].(map[string]any)
		if !ok {
			return nil
		}
		current, ok = properties[part].(map[string]any)
		if !ok {
			return nil
		}
	}
	return requestPhaseResolveSchemaRef(root, current)
}

func requestPhaseResolveSchemaRef(root, schema map[string]any) map[string]any {
	ref, ok := schema["$ref"].(string)
	if !ok || !strings.HasPrefix(ref, "#/$defs/") {
		return schema
	}
	definitions, ok := root["$defs"].(map[string]any)
	if !ok {
		return schema
	}
	definition, ok := definitions[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	if !ok {
		return schema
	}
	return requestPhaseResolveSchemaRef(root, definition)
}
