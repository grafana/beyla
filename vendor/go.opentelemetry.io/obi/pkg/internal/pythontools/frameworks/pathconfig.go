// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package frameworks // import "go.opentelemetry.io/obi/pkg/internal/pythontools/frameworks"

type PythonPathConfig struct {
	IgnorePythonEnvironment bool
	SafePath                bool
}

// Apply keeps the configuration even when the launch names no application:
// the import path still follows it.
func (config PythonPathConfig) Apply(launch PythonLaunch) PythonLaunch {
	launch.PathConfig = config
	return launch
}
