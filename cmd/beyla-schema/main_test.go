// Copyright Grafana Labs
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/services"

	"github.com/grafana/beyla/v3/pkg/beyla"
)

func TestSurveySchemaIncludesNestedGlobAttributes(t *testing.T) {
	g := NewSchemaGenerator()
	g.inlineFields["SurveySelector"] = []string{"GlobAttributes"}
	g.inlineFields["GlobAttributes"] = []string{"MetadataGlobMap"}
	reflector := &jsonschema.Reflector{
		FieldNameTag: "yaml", RequiredFromJSONSchemaTags: true,
		AllowAdditionalProperties: true, ExpandedStruct: true,
		Mapper: g.customMapper(),
	}
	schema := reflector.Reflect(&beyla.Config{})
	g.processInlineFields(schema)

	survey, ok := schema.Definitions["SurveySelector"]
	require.True(t, ok)
	for _, field := range []string{"exe_path", "cmd_args", "open_ports", "k8s_pod_labels", "socket_apps"} {
		_, ok := survey.Properties.Get(field)
		assert.True(t, ok, "survey schema must include %s", field)
	}
	for field := range services.AllowedAttributeNames {
		_, ok := survey.Properties.Get(field)
		assert.True(t, ok, "survey schema must include metadata field %s", field)
	}
	_, ok = schema.Definitions["GlobAttributes"].Properties.Get("socket_apps")
	assert.False(t, ok, "socket_apps must remain survey-only")
	_, ok = schema.Definitions["BeylaDiscoveryConfig"].Properties.Get("socket_apps")
	assert.False(t, ok, "socket_apps must not be a global discovery option")
}

func TestCohereConfigSchema(t *testing.T) {
	reflector := &jsonschema.Reflector{FieldNameTag: "yaml", RequiredFromJSONSchemaTags: true}
	schema := reflector.Reflect(&beyla.Config{})
	addBeylaConfigFields(schema)

	genAI, ok := schema.Definitions["GenAIConfig"]
	require.True(t, ok)
	cohere, ok := genAI.Properties.Get("cohere")
	require.True(t, ok)
	enabled, ok := cohere.Properties.Get("enabled")
	require.True(t, ok)
	assert.Equal(t, "boolean", enabled.Type)
	assert.Equal(t, false, enabled.Default)
}

func TestLogDefaultsAreAllowedExplicitConfigValues(t *testing.T) {
	reflector := &jsonschema.Reflector{FieldNameTag: "yaml", RequiredFromJSONSchemaTags: true, ExpandedStruct: true}
	schema := reflector.Reflect(&beyla.Config{})
	addBeylaConfigFields(schema)
	for _, field := range []string{"log_format", "log_config"} {
		property, ok := schema.Properties.Get(field)
		require.True(t, ok)
		assert.Contains(t, property.Enum, "", "empty is a valid explicit default for %s", field)
	}
}

func TestV1RuntimeAliasSchemasMergeIntoConfigSchema(t *testing.T) {
	root, err := filepath.Abs(".")
	require.NoError(t, err)
	root = findModuleRoot(root)
	require.NotEmpty(t, root)
	g := NewSchemaGenerator()
	obiRoot := findOBIModuleRoot(root)
	require.NotEmpty(t, obiRoot)
	g.scanPackages(obiRoot, obiPackagesToScan)
	g.scanPackages(root, beylaPackagesToScan)
	reflector := &jsonschema.Reflector{
		RequiredFromJSONSchemaTags: true,
		AllowAdditionalProperties:  true,
		ExpandedStruct:             true,
		FieldNameTag:               "yaml",
		Mapper:                     g.customMapper(),
	}
	schema := reflector.Reflect(&beyla.Config{})
	addBeylaConfigFields(schema)
	aliasReflector := *reflector
	aliasReflector.ExpandedStruct = false
	for i, alias := range beyla.V1RuntimeAliasSchemaValues() {
		prefix := fmt.Sprintf("BeylaV1Alias%d_", i)
		aliasSchema := aliasReflector.Reflect(alias)
		g.processEnvVars(aliasSchema)
		g.prefixAliasEnvVars(aliasSchema, prefix)
		require.NoError(t, mergeAliasSchema(schema, aliasSchema, prefix))
	}
	g.processInlineFields(schema)
	g.processEnvVars(schema)

	for _, path := range [][]string{
		{"ebpf", "go_channel_links"},
		{"ebpf", "payload_extraction", "http", "aws", "s3"},
		{"metrics", "connection_info_ttl"},
		{"attributes", "kubernetes", "meta_cache_tls", "ca_file"},
		{"discovery", "capture_policy", "match_order"},
		{"discovery", "rules"},
		{"routes", "incoming", "patterns"},
		{"filter", "application_by_instrumentation"},
	} {
		require.NotNil(t, schemaPropertyAtPath(schema, path...), "schema path %s", strings.Join(path, "."))
	}

	goChannelLinks := schemaPropertyAtPath(schema, "ebpf", "go_channel_links")
	require.NotNil(t, goChannelLinks.Extras)
	assert.Equal(t, "BEYLA_EBPF_GO_CHANNEL_LINKS", goChannelLinks.Extras["x-env-var"])
	appFilters := schemaPropertyAtPath(schema, "filter", "application_by_instrumentation")
	require.NotNil(t, appFilters.AdditionalProperties, "protocol-keyed filters must remain a map schema")
	assert.Nil(t, schemaPropertyAtPath(schema, "discovery", "unknown_alias_field"),
		"schema merge must not introduce properties outside the typed alias parser")

	loaded, err := beyla.LoadConfig(strings.NewReader("trace_printer: text\ndiscovery:\n  rules:\n    - action: include\n      match:\n        process:\n          language_glob: [go]\nroutes:\n  incoming:\n    patterns: [\"/orders/{id}\"]\nebpf:\n  go_channel_links: false\n"))
	require.NoError(t, err, "representative config covered by the merged schema must load")
	require.NotNil(t, loaded.V2ProtocolSelection())
}

func schemaPropertyAtPath(root *jsonschema.Schema, path ...string) *jsonschema.Schema {
	current := root
	for _, segment := range path {
		current = resolveSchemaRef(root, current)
		if current == nil || current.Properties == nil {
			return nil
		}
		var ok bool
		current, ok = current.Properties.Get(segment)
		if !ok {
			return nil
		}
	}
	return resolveSchemaRef(root, current)
}
