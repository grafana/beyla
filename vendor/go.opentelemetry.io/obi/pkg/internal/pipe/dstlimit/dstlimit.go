// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package dstlimit bounds the number of distinct dst.name values that a metrics exporter reports for each source.
package dstlimit // import "go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"

import (
	"time"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// OtherName replaces the destination names of a source above the limit.
const OtherName = "~other"

// Limiter keeps up to limit destination names per source and reports the rest as OtherName.
// An exporter must run it from the goroutine that updates its series, with the clock and TTL of
// its expirers, so that a name is only released after the exporter has removed its series.
type Limiter[R any] struct {
	limit      int
	ttl        time.Duration
	attrs      func(*R) *pipe.CommonAttrs
	clock      func() time.Time
	lastExpiry time.Time
	// last time the exporter reported each destination name, per source
	sources map[source]map[string]time.Time
	// attributes of the records whose destination name the exporter reported in the current batch
	reported []*pipe.CommonAttrs
}

type source struct {
	namespace string
	name      string
}

// New returns nil, which exports every record unchanged, when limit is not positive.
func New[R any](limit int, ttl time.Duration, attrs func(*R) *pipe.CommonAttrs, clock func() time.Time) *Limiter[R] {
	if limit <= 0 {
		return nil
	}
	return &Limiter[R]{
		limit:      limit,
		ttl:        ttl,
		attrs:      attrs,
		clock:      clock,
		lastExpiry: clock(),
		sources:    map[source]map[string]time.Time{},
	}
}

// Export passes every record of the batch to export, which returns whether it updated a series
// that reports the destination name. Only those names count towards the limit. A record whose
// source is above the limit is passed as a copy reporting OtherName, because the batch is shared
// with other exporters.
func (l *Limiter[R]) Export(batch []*R, export func(*R) bool) {
	if l == nil {
		for _, record := range batch {
			export(record)
		}
		return
	}

	now := l.clock()
	l.expire(now)
	for _, record := range batch {
		a := l.attrs(record)
		limited := l.limited(record, a)
		if export(limited) && limited == record && a.DstName != "" {
			l.reserve(a, now)
			l.reported = append(l.reported, a)
		}
	}

	// read after the exporter updated the series, so that a name never expires before them
	reportedAt := l.clock()
	for _, a := range l.reported {
		l.sources[sourceOf(a)][a.DstName] = reportedAt
	}
	clear(l.reported)
	l.reported = l.reported[:0]
}

// limited returns the record itself when its source can report its destination name, or a copy
// that reports OtherName.
func (l *Limiter[R]) limited(record *R, a *pipe.CommonAttrs) *R {
	if a.DstName == "" {
		return record
	}
	names := l.sources[sourceOf(a)]
	if _, reserved := names[a.DstName]; reserved || len(names) < l.limit {
		return record
	}

	limited := *record
	l.attrs(&limited).DstName = OtherName
	return &limited
}

func (l *Limiter[R]) reserve(a *pipe.CommonAttrs, now time.Time) {
	src := sourceOf(a)
	names, ok := l.sources[src]
	if !ok {
		names = map[string]time.Time{}
		l.sources[src] = names
	}
	names[a.DstName] = now
}

func (l *Limiter[R]) expire(now time.Time) {
	// a zero TTL means that metrics never expire, so neither do the names
	if l.ttl <= 0 || now.Sub(l.lastExpiry) < l.ttl {
		return
	}
	l.lastExpiry = now

	for src, names := range l.sources {
		for name, reported := range names {
			// an OTLP expirer sweeps at most once per TTL, so it removes a series within twice the TTL
			if now.Sub(reported) >= 2*l.ttl {
				delete(names, name)
			}
		}
		if len(names) == 0 {
			delete(l.sources, src)
		}
	}
}

func sourceOf(a *pipe.CommonAttrs) source {
	return source{namespace: a.Metadata[attr.K8sSrcNamespace], name: a.SrcName}
}
