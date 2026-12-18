// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import "github.com/cilium/ebpf"

// ShrinkRustMaps avoids allocating Rust instrumentation state when it is off.
// The generic and Go tracers and the tpinjector share these internal maps, so
// all of them must call it.
func ShrinkRustMaps(spec *ebpf.CollectionSpec) {
	for _, name := range []string{
		"rust_capabilities", "rust_threads", "rust_task_context", "rust_live_spans", "rust_h2_streams",
		"rustls_configs", "rustls_flushes", "rustls_reads", "rustls_flush_storage", "rustls_read_connection_storage",
		"rustls_process_args", "rustls_connections", "rustls_connection_ciphers", "rustls_reader_args", "rustls_read_buffers",
		"rustls_plain_args", "rustls_process_storage", "rust_channel_context", "rust_hyper_offsets", "rust_hyper_channels",
		"rust_hyper_sends", "rust_hyper_receives",
	} {
		if m := spec.Maps[name]; m != nil {
			m.MaxEntries = 1
		}
	}
}
