// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

type rustProbeSet map[rustProbeKind][]uint64

type rustProbeAlternative struct {
	feature string
	probes  rustProbeSet
}

type rustProbeGroup struct {
	name         string
	alternatives []rustProbeAlternative
}

func planRustProbes(symbols rustProbeSymbols, tlsConfig BpfRustlsConfigT) []rustProbeGroup {
	var groups []rustProbeGroup
	add := func(name, feature string, addresses rustProbeSet, alternatives ...[]rustProbeKind) {
		group := rustProbeGroup{name: name}

		for _, kinds := range alternatives {
			probes := rustProbeSet{}

			for _, kind := range kinds {
				if len(addresses[kind]) == 0 {
					probes = nil
					break
				}
				probes[kind] = addresses[kind]
			}

			if len(probes) > 0 {
				alternativeFeature := feature
				// Only the core hook receives a deframer that can establish a socket binding.
				if tlsConfig.TlsExternalDeframer != 0 && (len(probes[rustlsClientProcess]) > 0 || len(probes[rustlsServerProcess]) > 0) {
					alternativeFeature = "tls-bind"
				}
				group.alternatives = append(group.alternatives, rustProbeAlternative{feature: alternativeFeature, probes: probes})
			}
		}

		if len(group.alternatives) > 0 {
			groups = append(groups, group)
		}
	}

	addresses := rustProbeSet{}
	for kind, offsets := range symbols.addresses {
		addresses[rustProbeKind(kind)] = offsets
	}

	add("Tokio poll", "task-poll", addresses, []rustProbeKind{rustTaskPoll}, []rustProbeKind{rustTaskHarnessPoll})
	add("Tokio deallocation", "task-dealloc", addresses, []rustProbeKind{rustTaskDealloc}, []rustProbeKind{rustTaskHarnessDealloc})
	add("Tokio task binding", "task-create", addresses, []rustProbeKind{rustTaskBind})
	add("Tokio allocation", "task-create", addresses, []rustProbeKind{rustTaskNew}, []rustProbeKind{rustTaskRawNew})
	add("Tokio initial task publication", "task-create", addresses, []rustProbeKind{rustTaskPublish})
	add("Tokio local bind", "task-create", addresses, []rustProbeKind{rustTaskBindLocal})
	add("Tokio blocking spawn", "task-create", addresses, []rustProbeKind{rustTaskSpawnBlocking})
	var scheduling []rustProbeKind
	for _, kind := range []rustProbeKind{rustTaskSchedule, rustTaskScheduleLocal} {
		if len(addresses[kind]) > 0 {
			scheduling = append(scheduling, kind)
		}
	}

	if len(scheduling) > 0 {
		add("Tokio spawn scheduling", "task-create", addresses,
			append([]rustProbeKind{rustTaskSpawn}, scheduling...),
			append([]rustProbeKind{rustTaskSpawnPublic}, scheduling...))
	}

	for _, envelope := range slices.Sorted(maps.Keys(symbols.hyperChannels)) {
		// Pair the same request/response types. HTTP/2 UnboundedSender is excluded.
		paths := [][]rustProbeKind{{rustHyperReceive}}
		for _, receive := range []rustProbeKind{rustHyperUnboundedReceive, rustHyperChannelReceive, rustHyperListReceive} {
			// Lower receivers also drain discarded messages. Only use them inside
			// the HTTP/1 client's normal request-writing path.
			paths = append(paths, []rustProbeKind{receive, rustHyperPollMessage}, []rustProbeKind{receive, rustHyperWrite})
		}

		var alternatives [][]rustProbeKind
		for _, path := range paths {
			for _, cleanup := range []rustProbeKind{rustHyperDrop, rustHyperChannelDrop} {
				alternatives = append(alternatives, append([]rustProbeKind{rustHyperSend, cleanup}, path...))
			}
		}

		add("Hyper HTTP/1 "+envelope, "hyper:"+envelope, symbols.hyperChannels[envelope], alternatives...)
	}

	if tlsConfig.Enabled != 0 {
		add("Rustls client processing", "tls-refresh", addresses, []rustProbeKind{rustlsClientProcess}, []rustProbeKind{rustlsClientLegacyProcess})
		add("Rustls server processing", "tls-refresh", addresses, []rustProbeKind{rustlsServerProcess}, []rustProbeKind{rustlsServerLegacyProcess})

		flush := [][]rustProbeKind{{rustlsFlushConnection}, {rustlsFlush}}
		if tlsConfig.TlsSendable != 0 {
			flush = append(flush, []rustProbeKind{rustlsFlushBuffer})
		}

		add("Rustls encrypted I/O binding", "tls-bind", addresses, flush...)
		add("Rustls peek/consume", "tls-read", addresses, []rustProbeKind{rustlsChunk, rustlsConsume}, []rustProbeKind{rustlsChunk, rustlsReaderConsume})
		add("Rustls read", "tls-read", addresses, []rustProbeKind{rustlsRead}, []rustProbeKind{rustlsReaderRead})
		add("Rustls scalar write", "tls-write", addresses, []rustProbeKind{rustlsWrite})
		add("Rustls vectored write", "tls-write", addresses, []rustProbeKind{rustlsWriteVectored})
	}

	return groups
}

func attachRustGroups(groups []rustProbeGroup, attach func(rustProbeSet) ([]io.Closer, error)) ([]io.Closer, map[string]bool, error) {
	var links, tlsLinks []io.Closer
	features := map[string]bool{}
	var failures []error

	for _, group := range groups {
		var lastError error

		for _, alternative := range group.alternatives {
			attached, err := attach(alternative.probes)
			if err != nil {
				for _, closer := range attached {
					_ = closer.Close()
				}
				lastError = err
				continue
			}

			if strings.HasPrefix(alternative.feature, "tls-") {
				tlsLinks = append(tlsLinks, attached...)
			} else {
				links = append(links, attached...)
			}
			features[alternative.feature] = true
			lastError = nil
			break
		}

		if lastError != nil {
			failures = append(failures, fmt.Errorf("%s: %w", group.name, lastError))
		}
	}

	if len(missingRustlsFeatures(features)) == 0 {
		links = append(links, tlsLinks...)
	} else {
		closeRustLinks(tlsLinks)
	}

	return links, features, errors.Join(failures...)
}

func missingRustlsFeatures(features map[string]bool) []string {
	// Binding suppresses ciphertext capture, so plaintext needs both directions.
	// Refresh-only process hooks cannot establish the initial socket binding.
	var missing []string
	for _, feature := range []string{"tls-bind", "tls-read", "tls-write"} {
		if !features[feature] {
			missing = append(missing, feature)
		}
	}
	return missing
}
