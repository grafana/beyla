// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata // import "go.opentelemetry.io/obi/pkg/metadata"

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/contrib/detectors/autodetect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
)

// ResourceDetector identifies a shared resource detector by its declarative name.
type ResourceDetector string

const (
	ResourceDetectorAzureVM ResourceDetector = "azure.vm"
	ResourceDetectorGCP     ResourceDetector = "gcp"
	ResourceDetectorEC2     ResourceDetector = "aws.ec2"
	ResourceDetectorECS     ResourceDetector = "aws.ecs"
)

// ResourceDetectors is an ordered selection of shared resource detectors.
// Nil uses automatic detection; an empty selection disables optional detection.
type ResourceDetectors []ResourceDetector

var defaultResourceDetectors = ResourceDetectors{
	ResourceDetectorAzureVM, ResourceDetectorGCP, ResourceDetectorEC2, ResourceDetectorECS,
}

// Enabled applies the automatic selection when detectors is nil.
func (detectors ResourceDetectors) Enabled(detector ResourceDetector) bool {
	if detectors == nil {
		detectors = defaultResourceDetectors
	}
	return slices.Contains(detectors, detector)
}

// ValidateResourceDetector rejects detectors whose identity describes the OBI
// process or container rather than the host shared by instrumented services.
func ValidateResourceDetector(name string) error {
	switch name {
	case "process", "service", "container", "docker", "telemetry.sdk", "aws.lambda", "azure.container_apps":
		return errors.New("detector describes the OBI process or container, not the instrumented applications")
	}
	if strings.HasPrefix(name, "process.") {
		return errors.New("detector describes the OBI process, not the instrumented applications")
	}
	if !slices.Contains(autodetect.Registered(), autodetect.ID(name)) {
		return fmt.Errorf("unknown resource detector %q", name)
	}
	return nil
}

// Shared detectors can also return attributes about the agent's workload, such
// as EKS container.id. Keep only host, cloud, and cluster metadata here.
type sharedResourceDetector struct {
	resource.Detector
}

func (d sharedResourceDetector) Detect(ctx context.Context) (*resource.Resource, error) {
	detected, err := d.Detector.Detect(ctx)
	if detected == nil {
		return nil, err
	}
	attrs := detected.Attributes()
	attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool {
		name := string(kv.Key)
		return !strings.HasPrefix(name, "cloud.") && !strings.HasPrefix(name, "host.") &&
			!strings.HasPrefix(name, "os.") && !strings.HasPrefix(name, "k8s.cluster.")
	})
	// Partial resources contain valid attributes even when optional fields are unavailable.
	if len(attrs) > 0 && errors.Is(err, resource.ErrPartialResource) {
		err = nil
	}
	return resource.NewWithAttributes(detected.SchemaURL(), attrs...), err
}

type hostResourceDetector struct{}

func (hostResourceDetector) Detect(ctx context.Context) (*resource.Resource, error) {
	return resource.New(ctx, resource.WithHost(), resource.WithOSType(), resource.WithDetectors(kernelResourceDetector{}))
}

type kernelResourceDetector struct{}

func (kernelResourceDetector) Detect(context.Context) (*resource.Resource, error) {
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		return nil, err
	}
	release := unix.ByteSliceToString(uname.Release[:])
	return resource.NewWithAttributes(semconv.SchemaURL, semconv.OSDescription(runtime.GOOS+" "+release)), nil
}
