// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"debug/elf"
	"errors"
	"runtime"
	"slices"
	"strings"

	"github.com/ianlancetaylor/demangle"

	"go.opentelemetry.io/obi/pkg/internal/procs"
)

type rustProbeKind uint8

const (
	rustTaskNew rustProbeKind = iota
	rustTaskRawNew
	rustTaskBind
	rustTaskPoll
	rustTaskDealloc
	rustTaskSpawn
	rustTaskSpawnPublic
	rustTaskSchedule
	rustTaskScheduleLocal
	rustTaskPublish
	rustTaskHarnessPoll
	rustTaskHarnessDealloc
	rustTaskBindLocal
	rustTaskSpawnBlocking
	rustlsClientProcess
	rustlsServerProcess
	rustlsClientLegacyProcess
	rustlsServerLegacyProcess
	rustlsChunk
	rustlsConsume
	rustlsReaderConsume
	rustlsWrite
	rustlsWriteVectored
	rustlsRead
	rustlsReaderRead
	rustlsFlush
	rustlsFlushConnection
	rustlsFlushBuffer
	rustHyperSend
	rustHyperReceive
	rustHyperDrop
	rustHyperUnboundedReceive
	rustHyperChannelReceive
	rustHyperListReceive
	rustHyperWrite
	rustHyperPollMessage
	rustHyperChannelDrop
	rustProbeCount
)

type rustProbeSymbols struct {
	hyperChannels map[string]rustProbeSet
	addresses     [rustProbeCount][]uint64
	hasHyper      bool
	hasTokio      bool
}

func resolveRustProbes(f *elf.File) (rustProbeSymbols, error) {
	probes := rustProbeSymbols{hyperChannels: map[string]rustProbeSet{}}
	type symbolMatch struct {
		kind     rustProbeKind
		envelope string
	}

	matches := map[string]symbolMatch{}

	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB ||
		(f.Machine != elf.EM_X86_64 || runtime.GOARCH != "amd64") &&
			(f.Machine != elf.EM_AARCH64 || runtime.GOARCH != "arm64") {
		return probes, errors.New("rust uprobes require a native 64-bit amd64 or arm64 executable")
	}

	hasHyper := false
	hasTokio := false

	syms, err := procs.FindExeSymbolsMatching(f, func(name string) bool {
		if !strings.HasPrefix(name, "_R") && !strings.HasPrefix(name, "_ZN") {
			return false
		}

		if !strings.Contains(name, "tokio") && !strings.Contains(name, "hyper") && !strings.Contains(name, "rustls") {
			return false
		}

		decoded, err := demangle.ToString(name, demangle.NoClones, demangle.MaxLength(16))
		if err != nil {
			return false
		}

		if strings.Contains(decoded, "hyper::client::") {
			hasHyper = true
		}

		if strings.Contains(decoded, "tokio::runtime::") {
			hasTokio = true
		}

		kind, ok := rustSymbolKind(decoded)
		if !ok {
			return false
		}

		// The callback's names alias an ELF mapping that closes after the scan.
		matches[strings.Clone(name)] = symbolMatch{kind: kind, envelope: rustHyperChannel(decoded)}
		return true
	})
	if err != nil {
		return probes, err
	}

	probes.hasHyper = hasHyper
	probes.hasTokio = hasTokio

	for name, sym := range syms {
		match := matches[name]
		if match.kind >= rustHyperSend {
			if match.envelope == "" {
				continue
			}

			if probes.hyperChannels[match.envelope] == nil {
				probes.hyperChannels[match.envelope] = rustProbeSet{}
			}

			channel := probes.hyperChannels[match.envelope]
			channel[match.kind] = append(channel[match.kind], sym.Off)
		} else {
			probes.addresses[match.kind] = append(probes.addresses[match.kind], sym.Off)
		}
	}

	for kind := range probes.addresses {
		slices.Sort(probes.addresses[kind])
		probes.addresses[kind] = slices.Compact(probes.addresses[kind])
	}

	for _, channel := range probes.hyperChannels {
		for kind, addresses := range channel {
			slices.Sort(addresses)
			channel[kind] = slices.Compact(addresses)
		}
	}

	if len(syms) == 0 {
		return rustProbeSymbols{}, errors.New("no supported Tokio, Hyper or Rustls symbols found")
	}

	return probes, nil
}

func rustHyperSymbolKind(name string) (rustProbeKind, bool) {
	if rustHyperChannel(name) != "" {
		if strings.HasPrefix(name, "<hyper::client::dispatch::Sender<") &&
			(strings.HasSuffix(name, ">::send") || strings.HasSuffix(name, ">::try_send")) {
			return rustHyperSend, true
		}
		if strings.HasPrefix(name, "<hyper::client::dispatch::Receiver<") && strings.HasSuffix(name, ">::poll_recv") {
			return rustHyperReceive, true
		}
		if strings.HasPrefix(name, "core::ptr::drop_glue::<") || strings.HasPrefix(name, "core::ptr::drop_in_place::<") ||
			strings.HasPrefix(name, "<hyper::client::dispatch::Receiver<") && strings.HasSuffix(name, " as core::ops::drop::Drop>::drop") {
			return rustHyperDrop, true
		}
		if strings.HasPrefix(name, "<tokio::sync::mpsc::unbounded::UnboundedReceiver<") && strings.HasSuffix(name, ">::poll_recv") {
			return rustHyperUnboundedReceive, true
		}
		if strings.HasPrefix(name, "<tokio::sync::mpsc::chan::Rx<") {
			if strings.HasSuffix(name, ", tokio::sync::mpsc::unbounded::Semaphore>>::recv") {
				return rustHyperChannelReceive, true
			}
			if strings.HasSuffix(name, ", tokio::sync::mpsc::unbounded::Semaphore> as core::ops::drop::Drop>::drop") {
				return rustHyperChannelDrop, true
			}
		}
		if strings.HasPrefix(name, "<tokio::sync::mpsc::list::Rx<") && strings.HasSuffix(name, ">::pop") {
			return rustHyperListReceive, true
		}
		if strings.HasPrefix(name, "<hyper::proto::h1::dispatch::Dispatcher<") && strings.HasSuffix(name, ", hyper::proto::h1::role::Client>>::poll_write") {
			return rustHyperWrite, true
		}
		if strings.HasPrefix(name, "<hyper::proto::h1::dispatch::Client<") && strings.HasSuffix(name, " as hyper::proto::h1::dispatch::Dispatch>::poll_msg") {
			return rustHyperPollMessage, true
		}
	}

	return 0, false
}

func rustlsSymbolKind(name string) (rustProbeKind, bool) {
	if name == "<rustls::vecbuf::ChunkVecBuffer>::write_to" {
		return rustlsFlushBuffer, true
	}

	if name == "<rustls::conn::CommonState>::write_tls" {
		return rustlsFlush, true
	}
	if strings.HasPrefix(name, "<rustls::conn::ConnectionCommon<") && strings.HasSuffix(name, ">::write_tls") {
		return rustlsFlushConnection, true
	}

	if strings.HasSuffix(name, ">::process_new_packets") {
		client := strings.Contains(name, "rustls::client::client_conn::")
		server := strings.Contains(name, "rustls::server::server_conn::")
		if strings.HasPrefix(name, "<rustls::conn::ConnectionCore<") {
			if client {
				return rustlsClientProcess, true
			}

			if server {
				return rustlsServerProcess, true
			}
		}

		if strings.HasPrefix(name, "<rustls::conn::ConnectionCommon<") {
			if client {
				return rustlsClientLegacyProcess, true
			}

			if server {
				return rustlsServerLegacyProcess, true
			}
		}
	}

	if name == "<rustls::conn::connection::Reader>::into_first_chunk" {
		return rustlsChunk, true
	}

	if name == "<rustls::vecbuf::ChunkVecBuffer>::consume_first_chunk" {
		return rustlsConsume, true
	}

	if strings.HasPrefix(name, "<rustls::conn::connection::Reader as ") && strings.HasSuffix(name, "::BufRead>::consume") {
		return rustlsReaderConsume, true
	}

	if (strings.HasPrefix(name, "<rustls::conn::Reader as ") || strings.HasPrefix(name, "<rustls::conn::connection::Reader as ")) &&
		(strings.HasSuffix(name, "::read::Read>::read") || strings.HasSuffix(name, "::Read>::read")) {
		return rustlsReaderRead, true
	}

	if name == "<rustls::vecbuf::ChunkVecBuffer>::read" {
		return rustlsRead, true
	}

	if strings.HasPrefix(name, "<rustls::conn::ConnectionCommon<") {
		if strings.HasSuffix(name, " as rustls::conn::connection::PlaintextSink>::write") || strings.HasSuffix(name, " as rustls::conn::PlaintextSink>::write") {
			return rustlsWrite, true
		}

		if strings.HasSuffix(name, " as rustls::conn::connection::PlaintextSink>::write_vectored") || strings.HasSuffix(name, " as rustls::conn::PlaintextSink>::write_vectored") {
			return rustlsWriteVectored, true
		}
	}

	return 0, false
}

func rustSymbolKind(name string) (rustProbeKind, bool) {
	if kind, ok := rustHyperSymbolKind(name); ok {
		return kind, true
	}

	if kind, ok := rustlsSymbolKind(name); ok {
		return kind, true
	}

	if name == "<tokio::runtime::scheduler::multi_thread::handle::Handle>::schedule_option_task_without_yield" {
		return rustTaskPublish, true
	}

	if strings.HasPrefix(name, "tokio::task::spawn::spawn::<") && strings.HasSuffix(name, ">") {
		return rustTaskSpawnPublic, true
	}

	if strings.HasPrefix(name, "<tokio::runtime::task::raw::RawTask>::new::<") && strings.HasSuffix(name, ">") {
		return rustTaskRawNew, true
	}

	if strings.HasPrefix(name, "<tokio::runtime::task::harness::Harness<") {
		if strings.HasSuffix(name, ">::poll") {
			return rustTaskHarnessPoll, true
		}

		if strings.HasSuffix(name, ">::dealloc") {
			return rustTaskHarnessDealloc, true
		}
	}

	// Tokio 0.2 can inline the thread-pool spawner into Runtime::spawn for individual futures.
	if (strings.HasPrefix(name, "<tokio::runtime::Runtime>::spawn::<") ||
		strings.HasPrefix(name, "<tokio::runtime::scheduler::Handle>::spawn::<") ||
		strings.HasPrefix(name, "<tokio::runtime::scheduler::multi_thread::handle::Handle>::spawn::<") ||
		strings.HasPrefix(name, "<tokio::runtime::scheduler::current_thread::Handle>::spawn::<") ||
		strings.HasPrefix(name, "<tokio::runtime::thread_pool::Spawner>::spawn::<") ||
		strings.HasPrefix(name, "<tokio::runtime::basic_scheduler::Spawner>::spawn::<")) && strings.HasSuffix(name, ">") {
		return rustTaskSpawn, true
	}

	if name == "<tokio::runtime::thread_pool::worker::Shared>::schedule" ||
		name == "<alloc::sync::Arc<tokio::runtime::scheduler::multi_thread::handle::Handle> as tokio::runtime::task::Schedule>::schedule" ||
		name == "<alloc::sync::Arc<tokio::runtime::scheduler::current_thread::Handle> as tokio::runtime::task::Schedule>::schedule" ||
		name == "<alloc::sync::Arc<tokio::runtime::basic_scheduler::Shared> as tokio::runtime::task::Schedule>::schedule" {
		return rustTaskSchedule, true
	}

	if name == "<tokio::runtime::scheduler::multi_thread::handle::Handle>::schedule_local" {
		return rustTaskScheduleLocal, true
	}

	if strings.HasPrefix(name, "<tokio::runtime::task::list::OwnedTasks<") && strings.HasSuffix(name, ">::bind_inner") {
		return rustTaskBind, true
	}

	// LocalSet spawns skip bind_inner. The JoinHandle their bind returns is the new task.
	if strings.HasPrefix(name, "<tokio::runtime::task::list::LocalOwnedTasks<") &&
		strings.Contains(name, ">>::bind::<") && strings.HasSuffix(name, ">") {
		return rustTaskBindLocal, true
	}

	if name == "<tokio::runtime::blocking::pool::Spawner>::spawn_task" {
		return rustTaskSpawnBlocking, true
	}

	if strings.HasPrefix(name, "tokio::runtime::task::raw::poll::<") || name == "tokio::runtime::task::raw::poll" {
		return rustTaskPoll, true
	}

	if strings.HasPrefix(name, "tokio::runtime::task::raw::dealloc::<") || name == "tokio::runtime::task::raw::dealloc" {
		return rustTaskDealloc, true
	}

	if strings.HasPrefix(name, "<tokio::runtime::task::core::Cell<") && strings.HasSuffix(name, ">::new") {
		return rustTaskNew, true
	}

	return 0, false
}

// The channel key pairs only the same request body and response types.
func rustHyperChannel(name string) string {
	for _, prefix := range []string{
		"<hyper::client::dispatch::Sender<", "<hyper::client::dispatch::Receiver<",
		"core::ptr::drop_glue::<hyper::client::dispatch::Receiver<",
		"core::ptr::drop_in_place::<hyper::client::dispatch::Receiver<",
		"<tokio::sync::mpsc::unbounded::UnboundedReceiver<hyper::client::dispatch::Envelope<",
		"<tokio::sync::mpsc::chan::Rx<hyper::client::dispatch::Envelope<",
		"<tokio::sync::mpsc::list::Rx<hyper::client::dispatch::Envelope<",
	} {
		if args := rustTypeArguments(name, prefix); strings.HasPrefix(args, "http::request::Request<") {
			return args
		}
	}
	for _, prefix := range []string{
		"<hyper::proto::h1::dispatch::Dispatcher<hyper::proto::h1::dispatch::Client<",
		"<hyper::proto::h1::dispatch::Client<",
	} {
		if body := rustTypeArguments(name, prefix); body != "" {
			return "http::request::Request<" + body + ">, http::response::Response<hyper::body::incoming::Incoming>"
		}
	}
	return ""
}

func rustTypeArguments(name, prefix string) string {
	if !strings.HasPrefix(name, prefix) {
		return ""
	}
	depth := 1
	for i := len(prefix); i < len(name); i++ {
		switch name[i] {
		case '<':
			depth++
		case '>':
			if name[i-1] == '-' {
				continue // Function return types use -> inside generic arguments.
			}
			depth--
			if depth == 0 {
				return name[len(prefix):i]
			}
		}
	}
	return ""
}
