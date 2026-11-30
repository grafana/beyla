// Package configbridge re-exports OBI's config v2 loader and file watcher.
//
// Those APIs live in go.opentelemetry.io/obi/cmd/obi/internal and
// go.opentelemetry.io/obi/internal/config.
package configbridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"

	"go.yaml.in/yaml/v3"

	"go.opentelemetry.io/obi/cmd/obi/internal/configcmd"
	"go.opentelemetry.io/obi/cmd/obi/internal/configload"
	"go.opentelemetry.io/obi/cmd/obi/internal/configwatch"
	"go.opentelemetry.io/obi/internal/config/convert"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/obi"
)

// RunConfigCommand runs OBI's `config validate` and `config migrate` commands.
// It reports whether args selected the config command group, and the exit code
// to use when it did.
func RunConfigCommand(args []string, stdout, stderr io.Writer) (bool, int) {
	return configcmd.MaybeRun(args, stdout, stderr)
}

// LoadV2 converts a standalone config v2 document into a runtime config.
func LoadV2(data []byte) (*obi.Config, error) {
	return configload.LoadV2(data)
}

// IsNotV2 reports whether err means the document is not config v2.
// Other load errors must not be treated as a v1 document.
func IsNotV2(err error) bool {
	var notV2 *schema.NotV2Error
	return errors.As(err, &notV2)
}

// IsV2 reports whether data is a standalone config v2 document. It returns an
// error when data looks like config v2 but is not valid. Malformed YAML is not
// reported as config v2, so the caller reports the syntax error in its own terms.
// Environment variables must already be expanded.
func IsV2(data []byte) (bool, error) {
	if err := yaml.Unmarshal(data, &yaml.Node{}); err != nil {
		return false, nil
	}
	_, _, err := schema.ParseStandaloneYAML(data)
	switch {
	case err == nil:
		return true, nil
	case IsNotV2(err):
		return false, nil
	default:
		return false, err
	}
}

// LayerV2 layers config v2 documents, from lower to higher priority, and
// converts the result into a runtime config. A non-nil base is the lowest
// priority layer: it is exported to a v2 document the same way as
// `obi config migrate` does. The base values that config v2 can't represent
// are kept, unless a document overrides them.
//
// Mappings are merged key by key, so a document only overrides the properties
// that it defines. Any other value, including sequences, is replaced as a whole.
// Environment variables must already be expanded in docs, so they are not
// expanded twice.
func LayerV2(base *obi.Config, docs ...[]byte) (*obi.Config, error) {
	var merged *yaml.Node
	var migrated *obi.Config
	if base != nil {
		var err error
		if merged, err = migratedRoot(base); err != nil {
			return nil, fmt.Errorf("converting configuration to config v2: %w", err)
		}
		// Converted before the merge, which modifies the nodes.
		if migrated, err = nodeToRuntime(merged); err != nil {
			return nil, fmt.Errorf("converting configuration to config v2: %w", err)
		}
	}

	for _, doc := range docs {
		root, err := yamlRoot(doc)
		if err != nil {
			return nil, err
		}
		merged = mergeNode(merged, root)
	}

	if merged == nil {
		return nil, errors.New("no configuration to layer")
	}
	cfg, err := nodeToRuntime(merged)
	if err != nil {
		return nil, fmt.Errorf("loading layered config v2: %w", err)
	}
	if base != nil {
		restoreUnconverted(reflect.ValueOf(cfg).Elem(), reflect.ValueOf(base).Elem(), reflect.ValueOf(migrated).Elem())
	}
	return cfg, nil
}

func nodeToRuntime(root *yaml.Node) (*obi.Config, error) {
	data, err := yaml.Marshal(root)
	if err != nil {
		return nil, err
	}
	doc, _, err := schema.ParseStandaloneYAML(data)
	if err != nil {
		return nil, err
	}
	return convert.DocumentToRuntime(doc)
}

// restoreUnconverted sets in layered the base values that the conversion to
// config v2 lost: those that differ between base and migrated, which is base
// converted without any document over it. A value that differs between layered
// and migrated was set by a document, so it is kept.
//
// It descends into structs whose fields are all exported, and handles any other
// value as a whole. Functions can't be compared, so they are skipped.
func restoreUnconverted(layered, base, migrated reflect.Value) {
	if layered.Kind() == reflect.Func || reflect.DeepEqual(base.Interface(), migrated.Interface()) {
		return
	}
	if layered.Kind() == reflect.Struct && allFieldsExported(layered.Type()) {
		for i := range layered.NumField() {
			restoreUnconverted(layered.Field(i), base.Field(i), migrated.Field(i))
		}
		return
	}
	if reflect.DeepEqual(layered.Interface(), migrated.Interface()) {
		layered.Set(base)
	}
}

func allFieldsExported(t reflect.Type) bool {
	for i := range t.NumField() {
		if !t.Field(i).IsExported() {
			return false
		}
	}
	return t.NumField() > 0
}

// migratedRoot mirrors the document export of migrateConfigForModeWithOptions
// in go.opentelemetry.io/obi/cmd/obi/internal/configcmd.
func migratedRoot(cfg *obi.Config) (*yaml.Node, error) {
	doc, ext := convert.RuntimeToV2(cfg)
	if !cfg.Enabled(obi.FeatureAppO11y) {
		ext.Capture.Policy.DefaultAction = schema.CaptureActionExclude
	}
	preserveV1DNSMetrics(cfg, ext)

	markEmptyMaps(reflect.ValueOf(doc))
	data, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	root, err := yamlRoot(data)
	if err != nil {
		return nil, err
	}
	unmarkEmptyMaps(root)
	return root, nil
}

// emptyMapMarker keeps the empty maps of a v2 document in its YAML, so it converts the same way
// as the document itself. Otherwise, omitempty drops them: for example, the always_on and
// always_off samplers are empty maps, so `sampler: {always_on: {}}` would become `sampler: {}`.
const emptyMapMarker = "obi-configbridge-empty-map"

func markEmptyMaps(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			markEmptyMaps(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				markEmptyMaps(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			markEmptyMaps(v.Index(i))
		}
	case reflect.Map:
		if v.IsNil() || v.Type().Key().Kind() != reflect.String {
			return
		}
		if v.Len() == 0 {
			v.SetMapIndex(reflect.ValueOf(emptyMapMarker).Convert(v.Type().Key()), reflect.Zero(v.Type().Elem()))
			return
		}
		for _, key := range v.MapKeys() {
			markEmptyMaps(v.MapIndex(key))
		}
	}
}

func unmarkEmptyMaps(node *yaml.Node) {
	if node.Kind == yaml.MappingNode {
		content := node.Content[:0]
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value != emptyMapMarker {
				content = append(content, node.Content[i], node.Content[i+1])
			}
		}
		node.Content = content
	}
	for _, child := range node.Content {
		unmarkEmptyMaps(child)
	}
}

// preserveV1DNSMetrics copies the function of the same name in
// go.opentelemetry.io/obi/cmd/obi/internal/configcmd.
func preserveV1DNSMetrics(cfg *obi.Config, ext *schema.Extension) {
	otelDNS := cfg.OTELMetrics.EndpointEnabled() &&
		instrumentations.NewInstrumentationSelection(
			cfg.OTELMetrics.Instrumentations,
		).DNSEnabled()
	prometheusDNS := cfg.Prometheus.EndpointEnabled() &&
		instrumentations.NewInstrumentationSelection(
			cfg.Prometheus.Instrumentations,
		).DNSEnabled()
	if otelDNS || prometheusDNS {
		ext.Capture.Instrumentation.DNS.Enabled.Metrics = true
	}
}

func yamlRoot(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing config v2 YAML: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, errors.New("empty config v2 document")
	}
	return doc.Content[0], nil
}

// mergeNode layers src over dst and returns the result, which may reuse both.
func mergeNode(dst, src *yaml.Node) *yaml.Node {
	if dst == nil || dst.Kind != yaml.MappingNode || src.Kind != yaml.MappingNode {
		return src
	}
	for i := 0; i+1 < len(src.Content); i += 2 {
		key, value := src.Content[i], src.Content[i+1]
		if j := mappingValueIndex(dst, key.Value); j >= 0 {
			dst.Content[j] = mergeNode(dst.Content[j], value)
		} else {
			dst.Content = append(dst.Content, key, value)
		}
	}
	return dst
}

func mappingValueIndex(mapping *yaml.Node, key string) int {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return i + 1
		}
	}
	return -1
}

// Watch polls path and applies discovery-criteria refreshes the same way OBI's
// cmd/obi process does.
func Watch(ctx context.Context, path string, initial []byte, refresh func(context.Context, *obi.Config) error) {
	configwatch.Watch(ctx, path, initial, refresh)
}
