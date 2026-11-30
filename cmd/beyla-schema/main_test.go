// Copyright Grafana Labs
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/services"

	"github.com/grafana/beyla/v3/pkg/beyla"
)

func TestDiscoverySelectorSchema(t *testing.T) {
	g := NewSchemaGenerator()
	g.inlineFields["SurveySelector"] = []string{"GlobAttributes"}
	g.inlineFields["GlobAttributes"] = []string{"MetadataGlobMap"}
	g.inlineFields["RegexSelector"] = []string{"MetadataRegexMap"}
	g.envVars["Config"] = map[string]string{"service_name": "OTEL_SERVICE_NAME", "service_namespace": "BEYLA_SERVICE_NAMESPACE"}
	g.envVars["MetaSourceLabels"] = map[string]string{"service_name": "OTEL_EBPF_KUBE_META_SOURCE_LABEL_SERVICE_NAME"}
	reflector := &jsonschema.Reflector{
		FieldNameTag: "yaml", RequiredFromJSONSchemaTags: true,
		AllowAdditionalProperties: true, ExpandedStruct: true,
		Mapper: g.customMapper(),
	}
	schema := reflector.Reflect(&beyla.Config{})
	g.processInlineFields(schema)
	g.processEnvVars(schema, "Config")
	for key, env := range g.envVars["Config"] {
		global, ok := schema.Properties.Get(key)
		require.True(t, ok)
		assert.Equal(t, env, global.Extras["x-env-var"])
		for _, name := range []string{"GlobAttributes", "RegexSelector"} {
			selector, ok := schema.Definitions[name].Properties.Get(key)
			require.True(t, ok)
			assert.NotContains(t, selector.Extras, "x-env-var")
		}
	}
	label, ok := schema.Definitions["MetaSourceLabels"].Properties.Get("service_name")
	require.True(t, ok)
	assert.Equal(t, g.envVars["MetaSourceLabels"]["service_name"], label.Extras["x-env-var"])

	instrumentationIdentityFields(schema)
	survey, ok := schema.Definitions["SurveySelector"]
	require.True(t, ok)
	for _, field := range []string{"exe_path", "cmd_args", "open_ports", "k8s_pod_labels", "socket_apps"} {
		_, ok := survey.Properties.Get(field)
		assert.True(t, ok, "survey schema must include %s", field)
	}
	for field := range services.AllowedAttributeNames {
		_, ok := survey.Properties.Get(field)
		assert.Equal(t, field != "service_name" && field != "service_namespace", ok, "survey metadata field %s", field)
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
