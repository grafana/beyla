// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"fmt"

	otelconfx "go.opentelemetry.io/contrib/otelconf/x"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/metadata"
)

func resourceDetectors(src *otelconfx.ExperimentalResourceDetection) (metadata.ResourceDetectors, error) {
	if src == nil {
		return nil, nil
	}
	if src.Attributes != nil {
		return nil, unsupportedV2Field("resource.detection/development.attributes")
	}

	detectors := make(metadata.ResourceDetectors, 0, len(src.Detectors))
	for i, entry := range src.Detectors {
		path := fmt.Sprintf("resource.detection/development.detectors[%d]", i)
		options, err := schema.ResourceDetectorOptions(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(options) != 1 {
			return nil, fmt.Errorf("%s must contain exactly one named detector", path)
		}
		for name, raw := range options {
			detectorPath := path + "." + name
			if err := metadata.ValidateResourceDetector(name); err != nil {
				return nil, fmt.Errorf("%s: %w", detectorPath, err)
			}
			if raw != nil {
				values, ok := raw.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%s options must be a mapping", detectorPath)
				}
				if err := rejectAdditionalProperties(detectorPath, values); err != nil {
					return nil, err
				}
			}
			detectors = append(detectors, metadata.ResourceDetector(name))
		}
	}
	return detectors, nil
}

func resourceDetection(detectors metadata.ResourceDetectors) *otelconfx.ExperimentalResourceDetection {
	if detectors == nil {
		return nil
	}
	detection := &otelconfx.ExperimentalResourceDetection{}
	for _, detector := range detectors {
		entry := otelconfx.ExperimentalResourceDetector{}
		switch detector {
		case metadata.ResourceDetectorEC2:
			entry.AWSEC2 = otelconfx.ExperimentalAWSEC2ResourceDetector{}
		case metadata.ResourceDetectorECS:
			entry.AWSECS = otelconfx.ExperimentalAWSECSResourceDetector{}
		case metadata.ResourceDetectorAzureVM:
			entry.AzureVM = otelconfx.ExperimentalAzureVMResourceDetector{}
		case metadata.ResourceDetectorGCP:
			entry.GCP = otelconfx.ExperimentalGCPResourceDetector{}
		case "aws.eks":
			entry.AWSEKS = otelconfx.ExperimentalAWSEKSResourceDetector{}
		case "container":
			entry.Container = otelconfx.ExperimentalContainerResourceDetector{}
		case "host":
			entry.Host = otelconfx.ExperimentalHostResourceDetector{}
		case "process":
			entry.Process = otelconfx.ExperimentalProcessResourceDetector{}
		case "service":
			entry.Service = otelconfx.ExperimentalServiceResourceDetector{}
		default:
			entry.AdditionalProperties = map[string]any{string(detector): map[string]any{}}
		}
		detection.Detectors = append(detection.Detectors, entry)
	}
	return detection
}
