package bexport

import (
	"go.opentelemetry.io/obi/pkg/export"
)

// we reserve our own space for Beyla-specific custom features.
// To not collide with OBI features, we start reserving positions
// at the most significant bit
const (
	FeatureProcess = export.Features((1 << 63) >> iota)
	// FeatureHostInfo enables Beyla's traces_host_info metric.
	FeatureHostInfo
	// FeatureGPU enables the GPU hardware metrics (hw.gpu.*) and the GPU usage
	// of the instrumented processes (process.gpu.*).
	FeatureGPU
)

func init() {
	export.AppO11yFeatures |= FeatureProcess | FeatureHostInfo
	export.FeatureMapper["application_process"] = FeatureProcess
	export.FeatureMapper["application_host"] = FeatureHostInfo
	export.FeatureMapper["gpu"] = FeatureGPU
	export.FeatureMapper["application_service_graph_connection_info"] = export.FeatureConnectionInfo
	// Beyla keeps parity with OBI config v2 for this opt-in feature while OBI's
	// standalone config v1 remains frozen. FeatureAll intentionally excludes it.
	export.FeatureMapper["stats_tcp_resets"] = export.FeatureStatsTCPResets
}

// Has is added here for convenience, as features.Feature has already a Has
// method but it's private.
// It returns true if all the flags in checkingFlags are present in src
func Has(src, checkingFlags export.Features) bool {
	return src&checkingFlags == checkingFlags
}

// Any returns true if any of the flags in checkingFlags is present in src.
// It's added here for convenience, as features.Feature has already an Any
// method but it's private.
func Any(src, checkingFlags export.Features) bool {
	return src&checkingFlags != 0
}
