// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly // import "go.opentelemetry.io/obi/pkg/internal/gpuolly"

import (
	"strconv"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

const hardwareTypeGPU = "gpu"

// StringGetters returns the function that reads the given attribute of a
// Reading as a string, for the Prometheus exporter.
func StringGetters(name attr.Name) (attributes.Getter[*Reading, string], bool) {
	get := stringGetter(name)

	// A driver can report text that is not valid UTF-8, which the exporters reject.
	return func(r *Reading) string { return attributes.SanitizeUTF8(get(r)) }, true
}

func stringGetter(name attr.Name) attributes.Getter[*Reading, string] {
	switch name {
	case attr.HWID:
		return func(r *Reading) string { return r.Device.ID }
	case attr.HWType:
		return func(*Reading) string { return hardwareTypeGPU }
	case attr.HWName, attr.HWModel:
		return func(r *Reading) string { return r.Device.Name }
	case attr.HWVendor:
		return func(r *Reading) string { return r.Device.Vendor }
	case attr.HWDriverVersion:
		return func(r *Reading) string { return r.Device.DriverVersion }
	case attr.HWGPUTask, attr.HWGPUClockDomain, attr.HWState, attr.HWLimitType, attr.HWSensorLocation, attr.ErrorType,
		attr.HWGPUClockThrottleReason, attr.HWGPUXidCode:
		return func(r *Reading) string { return r.Kind }
	case attr.ProcessPID:
		return func(r *Reading) string { return strconv.FormatUint(uint64(r.process().PID), 10) }
	case attr.ProcessExecutableName:
		return func(r *Reading) string { return r.process().ExecutableName }
	case attr.ServiceName:
		return func(r *Reading) string { return r.process().Service.Name }
	case attr.ServiceNamespace:
		return func(r *Reading) string { return r.process().Service.Namespace }
	case attr.ServiceInstanceID:
		return func(r *Reading) string { return r.process().Service.Instance }
	default:
		return func(r *Reading) string { return r.process().Metadata[name] }
	}
}

// Getters returns the function that reads the given attribute of a Reading,
// for the OpenTelemetry exporter.
func Getters(name attr.Name) (attributes.Getter[*Reading, attribute.KeyValue], bool) {
	key := name.OTEL()

	if name == attr.ProcessPID {
		return func(r *Reading) attribute.KeyValue { return key.Int64(int64(r.process().PID)) }, true
	}

	get, ok := StringGetters(name)

	return func(r *Reading) attribute.KeyValue { return key.String(get(r)) }, ok
}

var noProcess = &Process{}

func (r *Reading) process() *Process {
	if r.Process == nil {
		return noProcess
	}

	return r.Process
}
