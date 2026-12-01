// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package beyla

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type parityManifest struct {
	SchemaSource    string                `json:"schema_source"`
	Rows            []parityManifestEntry `json:"rows"`
	UnresolvedPaths []string              `json:"unresolved_paths"`
}

type parityManifestEntry struct {
	Path              string         `json:"path"`
	Scope             string         `json:"scope"`
	Class             string         `json:"class"`
	V1Path            any            `json:"v1_path"`
	Environment       any            `json:"env"`
	Reason            string         `json:"reason"`
	Probe             string         `json:"probe"`
	BaselineProbe     string         `json:"baseline_probe"`
	EnumValues        []any          `json:"enum_values"`
	ValueMappings     map[string]any `json:"value_mappings"`
	ValueTranslations map[string]any `json:"value_translations"`
}

type parityLeaf struct {
	Types      []string
	EnumValues []any
}

// TestOBIV2ParityManifestTracksPinnedSchemaAndPublicDocs is an exhaustive
// guard: a new OBI extension leaf or enum value must be classified and mapped
// in the manifest, and the documentation must expose that same mapping.
func TestOBIV2ParityManifestTracksPinnedSchemaAndPublicDocs(t *testing.T) {
	repo := parityRepoRoot(t)
	schemaBytes, err := os.ReadFile(filepath.Join(repo, ".obi-src/devdocs/config/version-2.0/obi-extension.schema.json"))
	require.NoError(t, err, "the pinned OBI submodule schema must be present")
	var upstream map[string]any
	require.NoError(t, json.Unmarshal(schemaBytes, &upstream))

	manifestBytes, err := os.ReadFile(filepath.Join(repo, "pkg/beyla/testdata/obi-v2-v1-parity.json"))
	require.NoError(t, err)
	var manifest parityManifest
	require.NoError(t, json.Unmarshal(manifestBytes, &manifest))
	require.Equal(t, ".obi-src/devdocs/config/version-2.0/obi-extension.schema.json", manifest.SchemaSource)
	require.NotEmpty(t, manifest.Rows)

	wantLeaves, err := collectParityLeaves(upstream)
	require.NoError(t, err, "schema traversal must not silently skip an unresolved reference")
	gotLeaves := make(map[string]parityManifestEntry, len(manifest.Rows))
	docEntries := make(map[string]parityManifestEntry, len(manifest.Rows))
	for _, entry := range manifest.Rows {
		path := entry.Path
		require.NotEmpty(t, path, "every manifest row needs an OBI path")
		docPath := parityDocPath(entry)
		require.NotContains(t, docEntries, docPath, "duplicate manifest path %q", docPath)
		docEntries[docPath] = entry
		if entry.Scope == "otel-provider" {
			continue
		}
		require.NotContains(t, gotLeaves, path, "duplicate OBI extension manifest path %q", path)
		gotLeaves[path] = entry
	}
	require.Equal(t, sortedKeys(wantLeaves), sortedKeys(gotLeaves),
		"manifest paths must exactly cover leaves from the checked-out OBI extension schema")
	require.Empty(t, manifest.UnresolvedPaths, "every schema leaf must be classified before this compatibility guard passes")

	publicSchemaBytes, err := os.ReadFile(filepath.Join(repo, "docs/config-schema.json"))
	require.NoError(t, err)
	var publicSchema map[string]any
	require.NoError(t, json.Unmarshal(publicSchemaBytes, &publicSchema))

	docBytes, err := os.ReadFile(filepath.Join(repo, "docs/sources/configure/obi-v2-v1-compatibility.md"))
	require.NoError(t, err)
	doc := string(docBytes)
	require.NotRegexp(t, regexp.MustCompile(`[0-9a-f]{40}`), doc,
		"documentation should describe the current submodule schema without a hardcoded revision")
	docRows := parseParityInventoryTable(t, doc)
	require.Equal(t, sortedKeys(docEntries), sortedKeys(docRows),
		"the documentation inventory must cover exactly the same schema leaves")

	for path, schemaLeaf := range wantLeaves {
		entry := gotLeaves[path]
		t.Run(path, func(t *testing.T) {
			require.Equal(t, normalizedEnumValues(schemaLeaf.EnumValues), normalizedEnumValues(entry.EnumValues),
				"documented manifest enum options must match the pinned schema")
			var allEnvs []string
			if entry.Class == "alias" || entry.Class == "existing-v1" {
				for _, v1Path := range parityPaths(t, entry.V1Path) {
					node, envs, ok := lookupPublicSchemaPath(publicSchema, v1Path)
					require.True(t, ok, "v1 mapping %q must be present in generated public schema", v1Path)
					require.False(t, publicSchemaNodeHasObjectChildren(publicSchema, node),
						"v1 mapping %q must identify a leaf value, not a broad ancestor object", v1Path)
					for _, env := range envs {
						if !containsString(allEnvs, env) {
							allEnvs = append(allEnvs, env)
						}
					}
				}
			}
			sort.Strings(allEnvs)
			wantEnvs := parityStrings(t, entry.Environment)
			sort.Strings(wantEnvs)
			require.Equal(t, wantEnvs, allEnvs,
				"manifest environment mapping must match generated v1 schema metadata")
			requireParityClassification(t, entry)
			if entry.Class == "rejected" {
				_, _, err := loadConfigFiles([]ConfigFile{{Path: "parity-rejected.yaml", Data: []byte(entry.Probe)}}, nil)
				require.ErrorContains(t, err, entry.Reason, "rejected probe must reach the pinned converter error")
			}
			if entry.Class == "reserved" {
				require.NotEmpty(t, entry.BaselineProbe, "reserved rows need a paired baseline probe without the unknown key")
				baseline, _, err := loadConfigFiles([]ConfigFile{{Path: "parity-baseline.yaml", Data: []byte(entry.BaselineProbe)}}, map[string]string{})
				require.NoError(t, err)
				withReserved, _, err := loadConfigFiles([]ConfigFile{{Path: "parity-reserved.yaml", Data: []byte(entry.Probe)}}, map[string]string{})
				require.NoError(t, err, "reserved extension probe must be accepted by the pinned converter")
				require.True(t, reflect.DeepEqual(baseline.AsOBI(), withReserved.AsOBI()),
					"reserved wildcard probe must not change any effective OBI runtime setting")
			}
			for value, mappedPaths := range entry.ValueMappings {
				require.Contains(t, schemaLeaf.EnumValues, value,
					"value-specific v1 mapping must be one of the pinned schema enum choices")
				for _, v1Path := range parityPaths(t, mappedPaths) {
					require.Contains(t, parityPaths(t, entry.V1Path), v1Path,
						"every value mapping path must be listed among the v1 source fields")
					_, _, ok := lookupPublicSchemaPath(publicSchema, v1Path)
					require.True(t, ok, "value mapping source %q must be present in public config schema", v1Path)
				}
			}
			if len(schemaLeaf.EnumValues) > 0 && (entry.Class == "alias" || entry.Class == "existing-v1") {
				mappedValues := make([]string, 0, len(entry.ValueMappings))
				for value := range entry.ValueMappings {
					mappedValues = append(mappedValues, value)
				}
				sort.Strings(mappedValues)
				wantValues := make([]string, 0, len(schemaLeaf.EnumValues))
				for _, value := range schemaLeaf.EnumValues {
					wantValues = append(wantValues, fmt.Sprint(value))
				}
				sort.Strings(wantValues)
				require.Equal(t, wantValues, mappedValues,
					"every supported enum choice needs an explicit identity or translated v1 mapping")
				translatedValues := make([]string, 0, len(entry.ValueTranslations))
				for value := range entry.ValueTranslations {
					translatedValues = append(translatedValues, value)
				}
				sort.Strings(translatedValues)
				require.Equal(t, wantValues, translatedValues,
					"every supported enum choice needs an explicit effective v1 value, including identity mappings")
				for token, translated := range entry.ValueTranslations {
					for _, v1Path := range parityPaths(t, entry.ValueMappings[token]) {
						node, _, ok := lookupPublicSchemaPath(publicSchema, v1Path)
						require.True(t, ok)
						require.True(t, publicSchemaAcceptsValue(publicSchema, node, translated),
							"translated value %v for OBI option %q must be valid at Beyla v1 key %q", translated, token, v1Path)
					}
				}
			}
			if entry.Class == "reserved" {
				require.True(t, isReservedWildcardEntry(entry, schemaLeaf),
					"only unconstrained additional-properties wildcard leaves can be reserved")
			}
			require.Equal(t, docRowFor(entry, schemaLeaf, publicSchema), docRows[parityDocPath(entry)],
				"documentation row must show the exact classification, Beyla key, environment variable, and enum/rejection detail")
		})
	}
	for path, entry := range docEntries {
		if entry.Scope == "otel-provider" {
			t.Run(path, func(t *testing.T) {
				requireParityClassification(t, entry)
				var allEnvs []string
				for _, v1Path := range parityPaths(t, entry.V1Path) {
					node, envs, ok := lookupPublicSchemaPath(publicSchema, v1Path)
					require.True(t, ok, "v1 mapping %q must be present in generated public schema", v1Path)
					require.False(t, publicSchemaNodeHasObjectChildren(publicSchema, node),
						"v1 mapping %q must identify a leaf value, not a broad ancestor object", v1Path)
					for _, env := range envs {
						if !containsString(allEnvs, env) {
							allEnvs = append(allEnvs, env)
						}
					}
				}
				sort.Strings(allEnvs)
				wantEnvs := parityStrings(t, entry.Environment)
				sort.Strings(wantEnvs)
				require.Equal(t, wantEnvs, allEnvs)
				require.Equal(t, docRowFor(entry, parityLeaf{}, publicSchema), docRows[path])
			})
		}
	}
}

func publicSchemaNodeHasObjectChildren(root map[string]any, node map[string]any) bool {
	if publicSchemaNodeHasUnion(root, node, map[string]bool{}) {
		// A union may contain object-shaped scalar values (for example a CIDR
		// string or a {cidr,name} value). The object branch is a value shape,
		// not an ancestor that hides additional Beyla settings.
		return false
	}
	for _, variant := range schemaVariants(root, node, map[string]bool{}) {
		if len(asMap(variant["properties"])) > 0 {
			return true
		}
		if additional, ok := variant["additionalProperties"].(map[string]any); ok && len(additional) > 0 {
			return true
		}
	}
	return false
}

func publicSchemaNodeHasUnion(root map[string]any, node map[string]any, seen map[string]bool) bool {
	if node == nil {
		return false
	}
	for _, keyword := range []string{"oneOf", "anyOf"} {
		if len(asSlice(node[keyword])) > 0 {
			return true
		}
	}
	if ref, ok := node["$ref"].(string); ok && !seen[ref] {
		seen[ref] = true
		if target := asMap(resolveJSONPointer(root, ref)); target != nil && publicSchemaNodeHasUnion(root, target, seen) {
			return true
		}
	}
	return false
}

func requireParityClassification(t *testing.T, entry parityManifestEntry) {
	t.Helper()
	switch entry.Class {
	case "alias", "existing-v1":
		require.NotNil(t, entry.V1Path, "supported runtime leaves require an exact Beyla v1 YAML mapping")
	case "metadata":
		require.True(t, isVersionMetadataEntry(entry), "metadata classification is reserved for the extension version marker")
		require.NotEmpty(t, entry.Reason, "metadata rows require an explanation")
		require.Nil(t, entry.V1Path)
	case "rejected", "reserved":
		require.NotEmpty(t, entry.Reason, "rejected and metadata rows require an explanation")
		require.Nil(t, entry.V1Path, "non-runtime/rejected rows do not claim a v1 runtime key")
		if entry.Class == "rejected" || entry.Class == "reserved" {
			require.NotEmpty(t, entry.Probe, "rejected/reserved rows require a converter-backed probe")
		}
	default:
		require.Fail(t, "unknown parity class %q", entry.Class)
	}
}

func isVersionMetadataEntry(entry parityManifestEntry) bool {
	return entry.Path == "version" && entry.Scope == ""
}

func isReservedWildcardEntry(entry parityManifestEntry, leaf parityLeaf) bool {
	return entry.Class == "reserved" && strings.HasSuffix(entry.Path, ".*") && containsString(leaf.Types, "any")
}

func TestParityClassificationRejectsMetadataEscape(t *testing.T) {
	require.True(t, isVersionMetadataEntry(parityManifestEntry{Path: "version"}))
	require.False(t, isVersionMetadataEntry(parityManifestEntry{Path: "capture.runtimes.go.enabled"}))
	require.False(t, isVersionMetadataEntry(parityManifestEntry{Path: "version", Scope: "otel-provider"}))
}

func TestReservedClassificationRequiresUnconstrainedWildcard(t *testing.T) {
	require.True(t, isReservedWildcardEntry(parityManifestEntry{Class: "reserved", Path: "rules.*"}, parityLeaf{Types: []string{"any"}}))
	require.False(t, isReservedWildcardEntry(parityManifestEntry{Class: "reserved", Path: "rules.*"}, parityLeaf{Types: []string{"string"}}))
	require.False(t, isReservedWildcardEntry(parityManifestEntry{Class: "reserved", Path: "rules.action"}, parityLeaf{Types: []string{"any"}}))
}

func publicSchemaAcceptsValue(root, node map[string]any, value any) bool {
	for _, variant := range schemaVariants(root, node, map[string]bool{}) {
		enums := asSlice(variant["enum"])
		if len(enums) > 0 && !containsJSONValue(enums, value) {
			continue
		}
		for _, typ := range schemaTypes(variant) {
			switch typ {
			case "string":
				if _, ok := value.(string); ok {
					return true
				}
			case "boolean":
				if _, ok := value.(bool); ok {
					return true
				}
			case "integer":
				switch number := value.(type) {
				case int, int32, int64, uint, uint32, uint64:
					return true
				case float64:
					if number == float64(int64(number)) {
						return true
					}
				}
			case "number":
				switch value.(type) {
				case int, int32, int64, uint, uint32, uint64, float32, float64:
					return true
				}
			case "object":
				if _, ok := value.(map[string]any); ok {
					return true
				}
			case "array":
				if _, ok := value.([]any); ok {
					return true
				}
			}
		}
		if len(enums) > 0 && len(schemaTypes(variant)) == 0 {
			return true
		}
	}
	return false
}

func collectParityLeaves(schema map[string]any) (map[string]parityLeaf, error) {
	leaves := map[string]parityLeaf{}
	properties := asMap(schema["properties"])
	for name, value := range properties {
		if err := collectParityNode(schema, value, name, nil, leaves); err != nil {
			return nil, err
		}
	}
	return leaves, nil
}

func TestCollectParityLeavesEnumeratesNestedUnionMapAndArrayLeaves(t *testing.T) {
	schema := map[string]any{
		"$defs": map[string]any{
			"Settings": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nested": map[string]any{"type": "object", "properties": map[string]any{
						"enabled": map[string]any{"type": "boolean"},
					}},
					"choice": map[string]any{"anyOf": []any{
						map[string]any{"type": "string", "enum": []any{"a", "b"}},
						map[string]any{"type": "string", "enum": []any{"b", "c"}},
					}},
					"labels": map[string]any{"type": "object", "additionalProperties": map[string]any{
						"type": "array", "items": map[string]any{"type": "integer"},
					}},
					"tuple": map[string]any{"prefixItems": []any{
						map[string]any{"type": "string"}, map[string]any{"type": "integer"},
					}},
					"patterned": map[string]any{"type": "object", "patternProperties": map[string]any{
						"^x-": map[string]any{"type": "string"},
					}},
				},
			},
		},
		"properties": map[string]any{"settings": map[string]any{"$ref": "#/$defs/Settings"}},
	}
	leaves, err := collectParityLeaves(schema)
	require.NoError(t, err)
	for _, path := range []string{
		"settings.nested.enabled", "settings.choice", "settings.labels.*[]", "settings.tuple[0]", "settings.tuple[1]", "settings.patterned.*",
	} {
		require.Contains(t, leaves, path)
	}
	require.Equal(t, []any{"a", "b", "c"}, normalizedEnumValues(leaves["settings.choice"].EnumValues))
}

func TestCollectParityLeavesTracksClosedEmptyObjectSettings(t *testing.T) {
	schema := map[string]any{
		"properties": map[string]any{
			"presence_option": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			"constrained_option": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
				"minProperties":        1,
			},
		},
	}

	leaves, err := collectParityLeaves(schema)
	require.NoError(t, err)
	require.Equal(t, []string{"object"}, leaves["presence_option"].Types)
	require.Equal(t, []string{"object"}, leaves["constrained_option"].Types)
}

func TestCollectParityLeavesFailsClosedOnCyclesRefsAndUnknownShapes(t *testing.T) {
	for name, schema := range map[string]map[string]any{
		"unresolved reference": {
			"properties": map[string]any{"setting": map[string]any{"$ref": "#/$defs/missing"}},
		},
		"recursive reference": {
			"$defs":      map[string]any{"A": map[string]any{"$ref": "#/$defs/B"}, "B": map[string]any{"$ref": "#/$defs/A"}},
			"properties": map[string]any{"setting": map[string]any{"$ref": "#/$defs/A"}},
		},
		"unhandled keyword": {
			"properties": map[string]any{"setting": map[string]any{"futureStructuralKeyword": map[string]any{"type": "string"}}},
		},
		"unsupported standard structure": {
			"properties": map[string]any{"setting": map[string]any{"unevaluatedProperties": map[string]any{"type": "string"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := collectParityLeaves(schema)
			require.Error(t, err)
		})
	}
}

func TestLookupPublicSchemaPathTraversesUnionBranches(t *testing.T) {
	root := map[string]any{
		"properties": map[string]any{
			"network": map[string]any{
				"properties": map[string]any{
					"cidrs": map[string]any{
						"type":      "array",
						"x-env-var": "BEYLA_NETWORK_CIDRS",
						"items": map[string]any{"oneOf": []any{
							map[string]any{"type": "string"},
							map[string]any{"type": "object", "properties": map[string]any{
								"cidr": map[string]any{"type": "string"},
								"name": map[string]any{"type": "string"},
							}},
						}},
					},
				},
			},
		},
	}
	_, envs, ok := lookupPublicSchemaPath(root, "network.cidrs[].cidr")
	require.True(t, ok, "object-form array elements must be discoverable inside oneOf")
	require.Equal(t, []string{"BEYLA_NETWORK_CIDRS"}, envs)
}

func collectParityNode(root, raw any, path string, refs []string, leaves map[string]parityLeaf) error {
	if booleanSchema, ok := raw.(bool); ok {
		if booleanSchema {
			addParityLeaf(leaves, path, []string{"any"}, nil)
			return nil
		}
		return fmt.Errorf("schema for %s rejects every value", path)
	}
	node := asMap(raw)
	if node == nil {
		return fmt.Errorf("schema node %s is not an object", path)
	}
	if err := validateParitySchemaKeywords(node, path); err != nil {
		return err
	}
	if ref, ok := node["$ref"].(string); ok {
		if containsString(refs, ref) {
			return fmt.Errorf("recursive schema reference %q at %s needs an explicit parity representation", ref, path)
		}
		target := resolveJSONPointer(root, ref)
		if target == nil {
			return fmt.Errorf("schema reference %q at %s cannot be resolved", ref, path)
		}
		if err := collectParityNode(root, target, path, append(refs, ref), leaves); err != nil {
			return err
		}
	}
	for _, keyword := range []string{"allOf", "anyOf", "oneOf"} {
		for _, branch := range asSlice(node[keyword]) {
			branchMap := asMap(branch)
			if types := schemaTypes(branchMap); len(types) == 1 && types[0] == "null" {
				continue
			}
			if err := collectParityNode(root, branch, path, refs, leaves); err != nil {
				return err
			}
		}
	}
	for name, property := range asMap(node["properties"]) {
		if err := collectParityNode(root, property, path+"."+name, refs, leaves); err != nil {
			return err
		}
	}
	for pattern, property := range asMap(node["patternProperties"]) {
		if err := collectParityNode(root, property, path+".*", refs, leaves); err != nil {
			return fmt.Errorf("pattern property %q: %w", pattern, err)
		}
	}
	for index, property := range asSlice(node["prefixItems"]) {
		if err := collectParityNode(root, property, fmt.Sprintf("%s[%d]", path, index), refs, leaves); err != nil {
			return err
		}
	}
	if items := node["items"]; items != nil {
		if err := collectParityNode(root, items, path+"[]", refs, leaves); err != nil {
			return err
		}
	}
	if additional := node["additionalProperties"]; additional != nil {
		switch value := additional.(type) {
		case map[string]any:
			if err := collectParityNode(root, value, path+".*", refs, leaves); err != nil {
				return err
			}
		case bool:
			if value {
				addParityLeaf(leaves, path+".*", []string{"any"}, nil)
			}
		}
	}
	if rawNot, exists := node["not"]; exists && !supportedNonLeafConstraint(rawNot) {
		return fmt.Errorf("schema keyword %q at %s has an unsupported constraint shape", "not", path)
	}
	if rawPropertyNames, exists := node["propertyNames"]; exists && !supportedNonLeafConstraint(rawPropertyNames) {
		return fmt.Errorf("schema keyword %q at %s has an unsupported constraint shape", "propertyNames", path)
	}
	for _, key := range []string{"contains", "dependentSchemas", "if", "then", "else", "unevaluatedItems", "unevaluatedProperties", "additionalItems", "contentSchema"} {
		if node[key] != nil {
			return fmt.Errorf("schema keyword %q at %s is not supported by the parity walker", key, path)
		}
	}

	if enums, hasEnum := node["enum"]; hasEnum {
		addParityLeaf(leaves, path, schemaTypes(node), asSlice(enums))
	}
	if constant, hasConst := node["const"]; hasConst {
		addParityLeaf(leaves, path, schemaTypes(node), []any{constant})
	}
	if types := schemaTypes(node); len(types) > 0 && !hasSchemaChildren(node) && len(asSlice(node["enum"])) == 0 {
		addParityLeaf(leaves, path, types, nil)
	} else if !hasSchemaChildren(node) && len(schemaTypes(node)) == 0 {
		addParityLeaf(leaves, path, []string{"any"}, nil)
	}
	if containsString(schemaTypes(node), "object") && !hasDescendantParityLeaves(path, leaves) {
		// An object with no declared value children is itself a setting (for
		// example, a closed empty object used as a presence flag). Keep it in
		// the inventory rather than mistaking its empty properties map for a
		// structural group.
		addParityLeaf(leaves, path, schemaTypes(node), asSlice(node["enum"]))
	}
	return nil
}

func validateParitySchemaKeywords(node map[string]any, path string) error {
	for key := range node {
		if !supportedParitySchemaKeywords[key] {
			return fmt.Errorf("schema keyword %q at %s is not recognized by the parity walker", key, path)
		}
	}
	return nil
}

var supportedParitySchemaKeywords = map[string]bool{
	"$comment": true, "$defs": true, "$id": true, "$ref": true, "$schema": true,
	"additionalItems": true, "additionalProperties": true, "allOf": true, "anyOf": true,
	"const": true, "contains": true, "contentEncoding": true, "contentMediaType": true,
	"contentSchema": true, "default": true, "definitions": true, "dependencies": true,
	"deprecated": true, "description": true, "else": true, "enum": true, "examples": true,
	"exclusiveMaximum": true, "exclusiveMinimum": true, "format": true, "if": true,
	"items": true, "maxItems": true, "maxLength": true, "maxProperties": true,
	"maximum": true, "minItems": true, "minLength": true, "minProperties": true,
	"minimum": true, "multipleOf": true, "not": true, "oneOf": true, "pattern": true,
	"patternProperties": true, "prefixItems": true, "properties": true, "propertyNames": true,
	"readOnly": true, "required": true, "then": true, "title": true, "type": true,
	"unevaluatedItems": true, "unevaluatedProperties": true, "uniqueItems": true, "writeOnly": true,
}

func supportedNonLeafConstraint(raw any) bool {
	node := asMap(raw)
	if node == nil {
		return false
	}
	if len(node) == 1 {
		if _, ok := node["required"]; ok {
			return true
		}
		if _, ok := node["const"]; ok {
			return true
		}
	}
	if len(node) == 1 {
		if nested, ok := node["not"]; ok {
			return supportedNonLeafConstraint(nested)
		}
	}
	return false
}

func hasSchemaChildren(node map[string]any) bool {
	for _, key := range []string{"$ref", "properties", "patternProperties", "items", "prefixItems", "additionalProperties", "allOf", "anyOf", "oneOf", "not", "enum", "const"} {
		if node[key] != nil {
			return true
		}
	}
	return false
}

func hasDescendantParityLeaves(path string, leaves map[string]parityLeaf) bool {
	for candidate := range leaves {
		if strings.HasPrefix(candidate, path+".") || strings.HasPrefix(candidate, path+"[") {
			return true
		}
	}
	return false
}

func addParityLeaf(leaves map[string]parityLeaf, path string, types []string, values []any) {
	leaf := leaves[path]
	for _, typ := range types {
		if !containsString(leaf.Types, typ) {
			leaf.Types = append(leaf.Types, typ)
		}
	}
	if len(values) > 0 {
		for _, value := range values {
			if !containsJSONValue(leaf.EnumValues, value) {
				leaf.EnumValues = append(leaf.EnumValues, value)
			}
		}
		sort.Slice(leaf.EnumValues, func(i, j int) bool {
			left, _ := json.Marshal(leaf.EnumValues[i])
			right, _ := json.Marshal(leaf.EnumValues[j])
			return string(left) < string(right)
		})
	}
	leaves[path] = leaf
}

func containsJSONValue(values []any, value any) bool {
	for _, candidate := range values {
		if reflect.DeepEqual(normalizeJSON(candidate), normalizeJSON(value)) {
			return true
		}
	}
	return false
}

func schemaTypes(node map[string]any) []string {
	switch value := node["type"].(type) {
	case string:
		return []string{value}
	case []any:
		var result []string
		for _, item := range value {
			if text, ok := item.(string); ok && text != "null" {
				result = append(result, text)
			}
		}
		return result
	default:
		return nil
	}
}

func resolveJSONPointer(root any, ref string) any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	current := any(root)
	for _, segment := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		segment = strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
		switch value := current.(type) {
		case map[string]any:
			current = value[segment]
		case []any:
			var index int
			if _, err := fmt.Sscanf(segment, "%d", &index); err != nil || index < 0 || index >= len(value) {
				return nil
			}
			current = value[index]
		default:
			return nil
		}
	}
	return current
}

func lookupPublicSchemaPath(root map[string]any, path string) (map[string]any, []string, bool) {
	candidates := []map[string]any{root}
	var envs []string
	for _, segment := range parityPathSegments(path) {
		var next []map[string]any
		for _, candidate := range candidates {
			for _, variant := range schemaVariants(root, candidate, map[string]bool{}) {
				if env, ok := variant["x-env-var"].(string); ok && !containsString(envs, env) {
					envs = append(envs, env)
				}
				var child any
				switch segment {
				case "[]":
					child = variant["items"]
				case ".*", "*":
					child = variant["additionalProperties"]
				default:
					child = asMap(variant["properties"])[segment]
				}
				if nextMap := asMap(child); nextMap != nil {
					next = append(next, nextMap)
				}
			}
		}
		if len(next) == 0 {
			return nil, envs, false
		}
		candidates = next
	}
	for _, candidate := range candidates {
		for _, variant := range schemaVariants(root, candidate, map[string]bool{}) {
			if env, ok := variant["x-env-var"].(string); ok && !containsString(envs, env) {
				envs = append(envs, env)
			}
		}
	}
	return candidates[0], envs, true
}

func schemaVariants(root, node map[string]any, refs map[string]bool) []map[string]any {
	if node == nil {
		return nil
	}
	variants := []map[string]any{node}
	if ref, ok := node["$ref"].(string); ok && !refs[ref] {
		if target := asMap(resolveJSONPointer(root, ref)); target != nil {
			refs[ref] = true
			variants = append(variants, schemaVariants(root, target, refs)...)
			delete(refs, ref)
		}
	}
	for _, keyword := range []string{"allOf", "anyOf", "oneOf"} {
		for _, branch := range asSlice(node[keyword]) {
			branchMap := asMap(branch)
			if types := schemaTypes(branchMap); len(types) == 1 && types[0] == "null" {
				continue
			}
			variants = append(variants, schemaVariants(root, branchMap, refs)...)
		}
	}
	return variants
}

func parityPathSegments(path string) []string {
	var result []string
	for _, segment := range strings.Split(path, ".") {
		if strings.HasSuffix(segment, "[]") {
			result = append(result, strings.TrimSuffix(segment, "[]"), "[]")
			continue
		}
		result = append(result, segment)
	}
	return result
}

func parseParityInventoryTable(t *testing.T, markdown string) map[string][]string {
	t.Helper()
	const heading = "## Pinned OBI v2 extension field inventory"
	section := strings.SplitN(markdown, heading, 2)
	require.Len(t, section, 2, "compatibility page must include a pinned option inventory")
	section = strings.SplitN(section[1], "\n## ", 2)
	rows := map[string][]string{}
	for _, line := range strings.Split(section[0], "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "|")
		line = strings.TrimSuffix(line, "|")
		cells := strings.Split(line, "|")
		if len(cells) < 5 || strings.Contains(cells[0], "---") || strings.Contains(cells[0], "OBI v2") {
			continue
		}
		path := strings.Trim(strings.TrimSpace(cells[0]), "`")
		require.NotContains(t, rows, path, "duplicate documentation inventory row %q", path)
		rows[path] = trimParityCells(cells[1:])
	}
	return rows
}

func trimParityCells(cells []string) []string {
	result := make([]string, len(cells))
	for i, cell := range cells {
		result[i] = strings.TrimSpace(cell)
	}
	return result
}

func docRowFor(entry parityManifestEntry, schemaLeaf parityLeaf, publicSchema map[string]any) []string {
	var v1Paths []string
	var envs []string
	for _, path := range parityPathsNoTest(entry.V1Path) {
		v1Paths = append(v1Paths, path)
		_, pathEnvs, _ := lookupPublicSchemaPath(publicSchema, path)
		for _, env := range pathEnvs {
			if !containsString(envs, env) {
				envs = append(envs, env)
			}
		}
	}
	sort.Strings(v1Paths)
	sort.Strings(envs)
	key := "—"
	if len(v1Paths) > 0 {
		key = codeCell(strings.Join(v1Paths, ", "))
	}
	env := "—"
	if len(envs) > 0 {
		env = codeCell(strings.Join(envs, ", "))
	}
	detail := entry.Reason
	if entry.Class == "rejected" {
		detail = codeCell(detail)
	}
	enumValues := schemaLeaf.EnumValues
	if entry.Scope == "otel-provider" {
		enumValues = entry.EnumValues
	}
	if len(enumValues) > 0 {
		encoded, _ := json.Marshal(normalizedEnumValues(enumValues))
		if detail != "" {
			detail += "; "
		}
		detail += "Allowed values: " + codeCell(strings.ReplaceAll(string(encoded), "|", "&#124;"))
	}
	if len(entry.ValueMappings) > 0 {
		encoded, _ := json.Marshal(entry.ValueMappings)
		if detail != "" {
			detail += "; "
		}
		detail += "Value mappings: " + codeCell(strings.ReplaceAll(string(encoded), "|", "&#124;"))
	}
	if len(entry.ValueTranslations) > 0 {
		encoded, _ := json.Marshal(entry.ValueTranslations)
		if detail != "" {
			detail += "; "
		}
		detail += "V1 values: " + codeCell(strings.ReplaceAll(string(encoded), "|", "&#124;"))
	}
	return []string{codeCell(docClass(entry.Class)), key, env, detail}
}

func codeCell(value string) string {
	if value == "" || value == "—" {
		return value
	}
	return "`" + value + "`"
}

func parityDocPath(entry parityManifestEntry) string {
	if entry.Scope == "otel-provider" {
		return entry.Path
	}
	return "extensions.obi." + entry.Path
}

func docClass(class string) string {
	switch class {
	case "alias":
		return "Alias"
	case "existing-v1":
		return "Existing v1"
	case "rejected":
		return "Rejected"
	case "metadata":
		return "Metadata"
	case "reserved":
		return "Reserved"
	default:
		return class
	}
}

func parityRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "../.."))
}

func parityPaths(t *testing.T, value any) []string {
	t.Helper()
	paths := parityPathsNoTest(value)
	require.NotEmpty(t, paths, "supported parity rows need at least one v1 path")
	return paths
}

func parityPathsNoTest(value any) []string {
	switch typed := value.(type) {
	case string:
		if typed != "" {
			return []string{typed}
		}
	case []any:
		var result []string
		for _, item := range typed {
			if path, ok := item.(string); ok {
				result = append(result, path)
			}
		}
		return result
	}
	return nil
}

func parityStrings(t *testing.T, value any) []string {
	t.Helper()
	if value == nil {
		return nil
	}
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		var result []string
		for _, item := range typed {
			text, ok := item.(string)
			require.True(t, ok, "environment values must be strings")
			result = append(result, text)
		}
		return result
	default:
		return nil
	}
}

func normalizedEnumValues(values []any) []any {
	normalized := make([]any, len(values))
	for i, value := range values {
		normalized[i] = normalizeJSON(value)
	}
	sort.Slice(normalized, func(i, j int) bool {
		left, _ := json.Marshal(normalized[i])
		right, _ := json.Marshal(normalized[j])
		return string(left) < string(right)
	})
	return normalized
}

func normalizeJSON(value any) any {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var normalized any
	if json.Unmarshal(data, &normalized) != nil {
		return value
	}
	return normalized
}

func sortedKeys[T any](items map[string]T) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func asMap(value any) map[string]any {
	result, _ := value.(map[string]any)
	return result
}

func asSlice(value any) []any {
	result, _ := value.([]any)
	return result
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
