// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package filter drops pipeline records that do not match configured conditions.
// Each [Matcher] reads one record attribute through an [attributes.Getter] and
// compares it with a glob pattern or with numeric bounds such as greater_than or equals.
// [ByAttribute] runs these matchers as a pipeline stage, and [ByDynamicPID] is a
// second stage that keeps only records from dynamically selected applications.
package filter // import "go.opentelemetry.io/obi/pkg/filter"
