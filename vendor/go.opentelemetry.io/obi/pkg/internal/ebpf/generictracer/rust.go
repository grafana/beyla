// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	lru "github.com/hashicorp/golang-lru/v2"

	"go.opentelemetry.io/obi/internal/rustabi"
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

type rustTarget struct {
	hyperExecutable BpfExecutableKeyT
	lifecycle       *exec.FileInfo
	links           []io.Closer
}

type rustController struct {
	hyperUsers  map[BpfExecutableKeyT]uint32
	tracer      *Tracer
	mu          sync.Mutex
	targets     map[app.PID]*rustTarget
	closed      bool
	attaching   sync.WaitGroup
	executables *lru.Cache[rustExecutableKey, *rustExecutable]
}

// rustAttachment is prepared without the controller lock. Only the PID's current
// target may publish capabilities or acquire a reference to shared executable offsets.
type rustAttachment struct {
	executable        BpfExecutableKeyT
	links             []io.Closer
	capabilities      BpfRustCapabilitiesT
	tls               BpfRustlsConfigT
	hyper             *BpfRustHyperOffsetsT
	expectedStartTime uint64
}

func newRustController(tracer *Tracer) *rustController {
	if !tracer.cfg.Rust.Enabled {
		return nil
	}
	return &rustController{
		tracer:      tracer,
		targets:     map[app.PID]*rustTarget{},
		executables: newRustExecutableCache(),
	}
}

func (c *rustController) allow(pid app.PID, fi *exec.FileInfo) {
	if fi == nil || fi.SDKLanguage() != svc.InstrumentableRust || fi.StartTime() == 0 {
		return
	}

	target := c.register(pid, fi)
	if target == nil {
		return
	}
	defer c.attaching.Done()

	// Reading the executable and attaching uprobes is slow: other PIDs must not wait on it.
	attachment, err := c.attach(pid, fi)
	c.commit(pid, target, attachment, err)
}

// register claims the PID for a new lifecycle, or returns nil when there is nothing to attach.
func (c *rustController) register(pid app.PID, fi *exec.FileInfo) *rustTarget {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed || c.tracer.bpfObjects.RustCapabilities == nil {
		return nil
	}

	if target := c.targets[pid]; target != nil {
		if target.lifecycle == fi {
			return nil
		}
		c.remove(pid)
	}

	// Remember unsupported binaries too, so discovery does not rescan them.
	target := &rustTarget{lifecycle: fi}
	c.targets[pid] = target
	c.attaching.Add(1)

	return target
}

// commit publishes an attachment only while its target still owns the PID. A PID
// blocked, replaced or closed during attachment only gets its new probes closed.
func (c *rustController) commit(pid app.PID, target *rustTarget, attachment rustAttachment, cause error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed || c.targets[pid] != target {
		closeRustLinks(attachment.links)
		return
	}

	if err := c.publish(pid, target, attachment); err != nil {
		_ = c.tracer.bpfObjects.RustCapabilities.Delete(uint32(pid))
		_ = c.tracer.bpfObjects.RustlsConfigs.Delete(uint32(pid))
		c.releaseHyperOffsets(target, c.tracer.bpfObjects.RustHyperOffsets)
		closeRustLinks(attachment.links)
		cause = errors.Join(cause, err)
	} else {
		target.links = attachment.links
		if target.hyperExecutable.Ino != 0 {
			c.tracer.log.Info("Enabled Hyper HTTP handoff", "pid", pid)
		}
		if attachment.tls.Enabled != 0 {
			c.tracer.log.Info("Enabled Rustls plaintext capture", "pid", pid)
		}
		if attachment.capabilities.TaskContext != 0 {
			c.tracer.log.Info("Enabled Tokio task tracking", "pid", pid)
		}
	}

	if errors.Is(cause, rustabi.ErrUnsupportedCompiler) {
		c.tracer.log.Info("Using generic instrumentation for Rust process", "pid", pid, "error", cause)
	} else if cause != nil {
		c.tracer.log.Debug("Rust context propagation unavailable", "pid", pid, "error", cause)
	}
}

func (c *rustController) publish(pid app.PID, target *rustTarget, attachment rustAttachment) error {
	if attachment.capabilities.TaskContext == 0 && attachment.tls.Enabled == 0 {
		return nil
	}

	objects := &c.tracer.bpfObjects
	if err := checkRustLifecycle(pid, attachment.expectedStartTime); err != nil {
		return err
	}

	if attachment.tls.Enabled != 0 {
		if err := objects.RustlsConfigs.Put(uint32(pid), attachment.tls); err != nil {
			return err
		}
	}
	if attachment.hyper != nil && attachment.capabilities.TaskContext != 0 {
		if err := c.retainHyperOffsets(target, attachment, objects.RustHyperOffsets); err != nil {
			c.tracer.log.Debug("Hyper HTTP/1 offsets unavailable", "pid", pid, "error", err)
		}
	}
	return objects.RustCapabilities.Put(uint32(pid), attachment.capabilities)
}

func closeRustLinks(links []io.Closer) {
	for _, closer := range links {
		_ = closer.Close()
	}
}

// attach does the slow per-executable work without writing any BPF map.
func (c *rustController) attach(pid app.PID, fi *exec.FileInfo) (rustAttachment, error) {
	expectedStartTime := fi.StartTime()
	if pid != fi.Pid() {
		// Grouped workers share their parent's executable and service FileInfo.
		childStartTime, err := procs.StartTime(pid)
		if err != nil {
			return rustAttachment{}, err
		}
		expectedStartTime = childStartTime
	}

	target, err := fi.OpenExecutable()
	if err != nil {
		return rustAttachment{}, err
	}

	defer target.Close()

	// Replicas and forked workers of one binary reuse its compiler and symbol analysis.
	executable := analyzeRustExecutable(c.executables, target)
	if executable.err != nil {
		return rustAttachment{}, executable.err
	}

	probes := executable.probes
	if executable.hyper == nil {
		probes.hyperChannels = nil
	}
	if executable.hyperErr != nil {
		c.tracer.log.Debug("Hyper HTTP handoff unavailable", "pid", pid, "error", executable.hyperErr)
	}
	tls := executable.tls
	if executable.tlsErr != nil {
		c.tracer.log.Debug("Rustls layout unavailable", "pid", pid, "error", executable.tlsErr)
	}
	groups := planRustProbes(probes, tls)
	path := fmt.Sprintf("/proc/self/fd/%d", target.Fd())

	exe, err := link.OpenExecutable(path)
	if err != nil {
		return rustAttachment{}, err
	}

	objects := &c.tracer.bpfObjects
	programs := []struct {
		kind    rustProbeKind
		program *ebpf.Program
		ret     bool
	}{
		{rustTaskPoll, objects.ObiRustTaskPollRet, true},
		{rustTaskHarnessPoll, objects.ObiRustTaskPollRet, true},
		{rustTaskHarnessPoll, objects.ObiRustTaskPoll, false},
		{rustTaskHarnessDealloc, objects.ObiRustTaskDealloc, false},
		{rustTaskNew, objects.ObiRustTaskNew, true},
		{rustTaskRawNew, objects.ObiRustTaskNew, true},
		{rustTaskBind, objects.ObiRustTaskBind, false},
		{rustTaskPublish, objects.ObiRustTaskBind, false},
		{rustTaskBindLocal, objects.ObiRustTaskNew, true},
		{rustTaskSpawnBlocking, objects.ObiRustTaskBind, false},
		{rustTaskSpawn, objects.ObiRustTaskSpawnRet, true},
		{rustTaskSpawn, objects.ObiRustTaskSpawn, false},
		{rustTaskSpawnPublic, objects.ObiRustTaskSpawnRet, true},
		{rustTaskSpawnPublic, objects.ObiRustTaskSpawn, false},
		{rustTaskSchedule, objects.ObiRustTaskSchedule, false},
		{rustTaskScheduleLocal, objects.ObiRustTaskScheduleLocal, false},

		{rustTaskDealloc, objects.ObiRustTaskDealloc, false},
		{rustHyperSend, objects.ObiRustHyperSendRet, true},
		{rustHyperSend, objects.ObiRustHyperSend, false},
		{rustHyperReceive, objects.ObiRustHyperReceiveRet, true},
		{rustHyperReceive, objects.ObiRustHyperReceive, false},
		{rustHyperDrop, objects.ObiRustHyperDrop, false},
		{rustHyperUnboundedReceive, objects.ObiRustHyperReceiveRet, true},
		{rustHyperUnboundedReceive, objects.ObiRustHyperUnboundedReceive, false},
		{rustHyperChannelReceive, objects.ObiRustHyperReceiveRet, true},
		{rustHyperChannelReceive, objects.ObiRustHyperChannelReceive, false},
		{rustHyperListReceive, objects.ObiRustHyperReceiveRet, true},
		{rustHyperListReceive, objects.ObiRustHyperListReceive, false},
		{rustHyperPollMessage, objects.ObiRustHyperWriteRet, true},
		{rustHyperPollMessage, objects.ObiRustHyperWrite, false},
		{rustHyperWrite, objects.ObiRustHyperWriteRet, true},
		{rustHyperWrite, objects.ObiRustHyperWrite, false},
		{rustHyperChannelDrop, objects.ObiRustHyperChannelDrop, false},

		{rustlsFlush, objects.ObiRustlsFlushRet, true},
		{rustlsFlush, objects.ObiRustlsFlush, false},
		{rustlsFlushConnection, objects.ObiRustlsFlushRet, true},
		{rustlsFlushConnection, objects.ObiRustlsFlushConnection, false},
		{rustlsFlushBuffer, objects.ObiRustlsFlushRet, true},
		{rustlsFlushBuffer, objects.ObiRustlsFlushBuffer, false},
		{rustlsClientProcess, objects.ObiRustlsProcessRet, true},
		{rustlsClientProcess, objects.ObiRustlsProcess, false},
		{rustlsServerProcess, objects.ObiRustlsProcessRet, true},
		{rustlsServerProcess, objects.ObiRustlsProcess, false},
		{rustlsClientLegacyProcess, objects.ObiRustlsProcessRet, true},
		{rustlsClientLegacyProcess, objects.ObiRustlsProcessLegacy, false},
		{rustlsServerLegacyProcess, objects.ObiRustlsProcessRet, true},
		{rustlsServerLegacyProcess, objects.ObiRustlsProcessLegacy, false},
		{rustlsChunk, objects.ObiRustlsFirstChunkRet, true},
		{rustlsChunk, objects.ObiRustlsFirstChunk, false},
		{rustlsConsume, objects.ObiRustlsConsume, false},
		{rustlsReaderConsume, objects.ObiRustlsReaderConsume, false},
		{rustlsReaderRead, objects.ObiRustlsPlainRet, true},
		{rustlsReaderRead, objects.ObiRustlsReaderRead, false},
		{rustlsRead, objects.ObiRustlsPlainRet, true},
		{rustlsRead, objects.ObiRustlsRead, false},
		{rustlsWrite, objects.ObiRustlsPlainRet, true},
		{rustlsWrite, objects.ObiRustlsWrite, false},
		{rustlsWriteVectored, objects.ObiRustlsPlainRet, true},
		{rustlsWriteVectored, objects.ObiRustlsWriteVectored, false},

		{rustTaskPoll, objects.ObiRustTaskPoll, false},
	}

	attachAlternative := func(alternative rustProbeSet) ([]io.Closer, error) {
		var attached []io.Closer
		for _, probe := range programs {
			addresses := alternative[probe.kind]
			if len(addresses) == 0 {
				continue
			}

			l, err := uprobe.Attach(exe, path, probe.program, uprobe.Options{
				Addresses: addresses, PID: uint32(pid), Return: probe.ret,
			})
			if err != nil {
				return attached, err
			}
			attached = append(attached, l)
		}

		for kind, name := range map[rustProbeKind]string{
			rustHyperReceive:          "hyper::Receiver::poll_recv",
			rustHyperUnboundedReceive: "tokio::UnboundedReceiver::poll_recv",
			rustHyperChannelReceive:   "tokio::chan::Rx::recv",
			rustHyperListReceive:      "tokio::list::Rx::pop",
		} {
			if len(alternative[kind]) > 0 {
				c.tracer.log.Debug("Attached Hyper HTTP receive path", "pid", pid, "probe", name)
			}
		}
		return attached, nil
	}

	links, features, attachErr := attachRustGroups(groups, attachAlternative)

	if attachErr != nil {
		c.tracer.log.Debug("Partial Rust probe attachment", "pid", pid, "error", attachErr)
	}

	capabilities := BpfRustCapabilitiesT{}
	if probes.hasTokio {
		capabilities.TokioRuntime = 1
	}

	if features["task-poll"] && (features["task-create"] || features["task-dealloc"]) {
		capabilities.TaskContext = 1
		if !probes.hasHyper {
			capabilities.ClientContext = 1
		}
	}

	if missing := missingRustlsFeatures(features); tls.Enabled != 0 && len(missing) > 0 {
		c.tracer.log.Debug("Rustls plaintext capture disabled: required probes unavailable", "pid", pid, "missing", missing)
		tls.Enabled = 0
	}

	if capabilities.TaskContext == 0 && tls.Enabled == 0 {
		closeRustLinks(links)
		return rustAttachment{}, errors.Join(errors.New("no usable Tokio or Rustls probes"), attachErr)
	}

	var hyper *BpfRustHyperOffsetsT
	if capabilities.TaskContext != 0 {
		for feature := range features {
			if strings.HasPrefix(feature, "hyper:") {
				hyper = executable.hyper
				break
			}
		}
	}

	return rustAttachment{
		executable:        executable.identity,
		hyper:             hyper,
		links:             links,
		capabilities:      capabilities,
		tls:               tls,
		expectedStartTime: expectedStartTime,
	}, nil
}

// checkRustLifecycle rejects a PID that no longer runs the process discovery saw.
func checkRustLifecycle(pid app.PID, expectedStartTime uint64) error {
	startTime, err := procs.StartTime(pid)
	if err != nil {
		return err
	}

	if startTime != expectedStartTime {
		return errors.New("rust process lifecycle changed during attachment")
	}

	return nil
}

func (c *rustController) block(pid app.PID, fi *exec.FileInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if target := c.targets[pid]; target != nil && (fi == nil || target.lifecycle == fi) {
		c.remove(pid)
	}
}

func (c *rustController) remove(pid app.PID) {
	c.releaseHyperOffsets(c.targets[pid], c.tracer.bpfObjects.RustHyperOffsets)
	if c.tracer.bpfObjects.RustlsConfigs != nil {
		_ = c.tracer.bpfObjects.RustlsConfigs.Delete(uint32(pid))
	}

	if c.tracer.bpfObjects.RustCapabilities != nil {
		_ = c.tracer.bpfObjects.RustCapabilities.Delete(uint32(pid))
	}

	for _, closer := range c.targets[pid].links {
		_ = closer.Close()
	}

	delete(c.targets, pid)
}

// Close waits for attachments in progress: their commits close the probes they
// attached, before the tracer closes the BPF programs those probes use.
func (c *rustController) Close() error {
	c.mu.Lock()
	c.closed = true

	for pid := range c.targets {
		c.remove(pid)
	}
	c.mu.Unlock()

	c.attaching.Wait()

	return nil
}
