// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package schema // import "go.opentelemetry.io/obi/internal/config/schema"

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"

	otelconfx "go.opentelemetry.io/contrib/otelconf/x"
)

// ResourceDetectorOptions includes SDK-specific detector names carried in the
// upstream model's AdditionalProperties alongside its explicitly modeled names.
func ResourceDetectorOptions(detector otelconfx.ExperimentalResourceDetector) (map[string]any, error) {
	result := map[string]any{}
	if detector.AdditionalProperties != nil {
		extra, ok := detector.AdditionalProperties.(map[string]any)
		if !ok {
			return nil, errors.New("detector properties must be a mapping")
		}
		maps.Copy(result, extra)
	}
	value := reflect.ValueOf(detector)
	for field := range value.Type().Fields() {
		options := value.FieldByIndex(field.Index)
		if options.Kind() != reflect.Map || options.IsNil() {
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
		if _, exists := result[name]; exists {
			return nil, fmt.Errorf("duplicate detector %q", name)
		}
		result[name] = options.Convert(reflect.TypeFor[map[string]any]()).Interface()
	}
	return result, nil
}

func (d *Document) decodeResourceDetectorExtensions(node *yaml.Node) error {
	if d.Resource == nil || d.Resource.DetectionDevelopment == nil {
		return nil
	}
	resourceNode, _ := mappingValue(node, "resource")
	detectionNode, _ := mappingValue(resourceNode, "detection/development")
	detectorsNode, ok := mappingValue(detectionNode, "detectors")
	if !ok || detectorsNode.Kind != yaml.SequenceNode {
		return nil
	}
	detectorType := reflect.TypeFor[otelconfx.ExperimentalResourceDetector]()
	for i, entry := range detectorsNode.Content {
		extra := map[string]any{}
		var fields map[string]any
		if err := entry.Decode(&fields); err != nil {
			return err
		}
		typed, err := ResourceDetectorOptions(d.Resource.DetectionDevelopment.Detectors[i])
		if err != nil {
			return err
		}
		for name, options := range fields {
			if _, known := yamlFieldType(detectorType, name); !known {
				extra[name] = options
			} else if _, present := typed[name]; !present {
				// Upstream does not mark null options as enabled through YAML aliases.
				extra[name] = options
			}
		}
		if len(extra) != 0 {
			d.Resource.DetectionDevelopment.Detectors[i].AdditionalProperties = extra
		}
	}
	return nil
}

// Upstream omitempty tags drop empty detector maps, and AdditionalProperties
// lacks an inline YAML tag. Encode complete entries so SDK names round-trip.
func preserveResourceDetectors(node *yaml.Node, resource *otelconfx.Resource) error {
	if resource == nil || resource.DetectionDevelopment == nil {
		return nil
	}
	resourceNode, _ := mappingValue(node, "resource")
	detectionNode, _ := mappingValue(resourceNode, "detection/development")
	detectorsNode, ok := mappingValue(detectionNode, "detectors")
	if !ok {
		return nil
	}
	for i, detector := range resource.DetectionDevelopment.Detectors {
		options, err := ResourceDetectorOptions(detector)
		if err != nil {
			return err
		}
		if err := detectorsNode.Content[i].Encode(options); err != nil {
			return err
		}
	}
	return nil
}
