// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package runtimemetrics // import "go.opentelemetry.io/obi/pkg/runtimemetrics"

import "go.opentelemetry.io/obi/pkg/appolly/app/svc"

// FeatureSet is implemented by feature configurations that can report whether
// the application_runtime feature is enabled.
type FeatureSet interface {
	AppRuntime() bool
}

// Enabled holds the runtime-metric feature gates shared by the exporters.
// Runtime is true when the application_runtime feature is enabled.
type Enabled struct {
	Runtime bool
}

// EnabledFeatures returns the runtime-metric feature gates from features.
func EnabledFeatures(features FeatureSet) Enabled {
	return Enabled{
		Runtime: features.AppRuntime(),
	}
}

// Any reports whether at least one runtime-metric feature is enabled.
func (e Enabled) Any() bool {
	return e.Runtime
}

func (e Enabled) ShouldReport(snapshot RuntimeMetricSnapshot) bool {
	if snapshot.Go != nil || snapshot.Histogram != nil {
		return e.Runtime && snapshot.Service.SDKLanguage == svc.InstrumentableGolang
	}
	if snapshot.JVM != nil || snapshot.Nodejs != nil ||
		snapshot.NodejsGC != nil || snapshot.NodejsHeapSpace != nil ||
		snapshot.NodejsResource != nil {
		return e.Runtime &&
			snapshot.Service.ExportModes.CanExportMetrics() &&
			snapshot.Service.Features.AppRuntime()
	}
	if snapshot.Python != nil {
		return e.Runtime &&
			snapshot.Service.SDKLanguage == svc.InstrumentablePython &&
			snapshot.Service.ExportModes.CanExportMetrics() &&
			snapshot.Service.Features.AppRuntime()
	}
	if snapshot.Dotnet != nil {
		return e.Runtime &&
			snapshot.Service.SDKLanguage == svc.InstrumentableDotnet &&
			snapshot.Service.ExportModes.CanExportMetrics() &&
			snapshot.Service.Features.AppRuntime()
	}
	return false
}
