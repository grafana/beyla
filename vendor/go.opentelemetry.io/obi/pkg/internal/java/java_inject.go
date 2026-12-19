// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package javaagent // import "go.opentelemetry.io/obi/pkg/internal/java"

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/internal/jvmtools/jvm"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
)

const (
	ObiJavaAgentFileName      = "obi-java-agent.jar"
	javaAgentEmbedPlaceholder = "OBI_JAVA_AGENT_PLACEHOLDER"
)

var (
	//go:embed embedded/obi-java-agent.jar
	embeddedJavaAgentBytes         []byte
	javaAgentEmbedPlaceholderBytes = []byte(javaAgentEmbedPlaceholder)
)

type JavaInjectError struct {
	Message string
	Cause   error
}

func (e *JavaInjectError) Error() string {
	return e.Message
}

// Unwrap keeps a wrapped cause reachable through errors.Is, so a caller can
// still tell a withheld signal from a failure to reach the JVM.
func (e *JavaInjectError) Unwrap() error {
	return e.Cause
}

type JavaInjector struct {
	log          *slog.Logger
	cfg          *obi.Config
	agentVersion string
	// Set by NewJavaInjector so struct-literal tests can pin agentVersion
	// (including "") without parsing the embedded JAR.
	agentVersionLazy bool
	agentVersionOnce sync.Once
	currentAttachID  int64
	mu               sync.Mutex
	newAttacher      func(*slog.Logger, int64, func(int64, func() error) error) jvmAttacher
}

type jvmAttacher interface {
	Init()
	Cleanup(context.Context) error
	Terminate() error
	Attach(context.Context, *procs.ProcessHandle, []string, bool) (io.ReadCloser, error)
}

func NewJavaInjector(cfg *obi.Config) (*JavaInjector, error) {
	log := slog.With("component", "javaagent.Injector")
	if !cfg.Java.Enabled {
		if cfg.AppRuntimeMetricsEnabled() {
			log.Warn("application_runtime is enabled but the Java agent is disabled " +
				"(javaagent.enabled=false): JVM GC duration, class loading, thread, and CPU metrics will not be collected")
		}
		return nil, nil
	}
	if err := ensureEmbeddedAgent(); err != nil {
		return nil, err
	}

	return &JavaInjector{
		cfg:              cfg,
		log:              log,
		agentVersionLazy: true,
		currentAttachID:  0,
	}, nil
}

func tempDirPath(root, dir string) (string, bool) {
	if root == "" {
		return "", false
	}

	cleanDir := filepath.Clean(dir)
	if !filepath.IsAbs(cleanDir) {
		return "", false
	}

	fullDir := filepath.Join(root, strings.TrimPrefix(cleanDir, "/"))
	rel, err := filepath.Rel(root, fullDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}

	return fullDir, true
}

func dirOK(root, dir string) bool {
	fullDir, ok := tempDirPath(root, dir)
	if !ok {
		return false
	}

	info, err := os.Stat(fullDir)
	if err != nil || !info.IsDir() {
		return false
	}

	// X_OK on directory doesn't mean execute, it means search/traverse, which the JVM will do when
	// loading the agent.
	return unix.Faccessat(unix.AT_FDCWD, fullDir, unix.R_OK|unix.W_OK|unix.X_OK, unix.AT_EACCESS) == nil
}

func (i *JavaInjector) findTempDir(root, tempDirEnv string) (string, error) {
	if tempDirEnv != "" && dirOK(root, tempDirEnv) {
		return tempDirEnv, nil
	}

	tmpDir := "/tmp"
	if dirOK(root, tmpDir) {
		return tmpDir, nil
	}

	tmpDir = "/var/tmp"
	if dirOK(root, tmpDir) {
		return tmpDir, nil
	}

	return "", errors.New("couldn't find suitable temp directory for injection")
}

func (i *JavaInjector) nextAttachID() int64 {
	i.mu.Lock()
	defer i.mu.Unlock()

	i.currentAttachID++
	return i.currentAttachID
}

func (i *JavaInjector) runIfCurrentAttach(
	attachID int64,
	fn func() error,
) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.currentAttachID != attachID {
		return nil
	}

	return fn()
}

// verifyTargetIdentity fails when Pid no longer refers to the process that was
// queued for injection. Every attach-side operation (entering the target's
// namespaces, dropping to its credentials, writing the agent into its root
// filesystem, and signaling it with SIGQUIT) is destructive to an unrelated
// process, so it must be preceded by this check.
//
// A target whose start time was never captured cannot be checked at all, so it
// is refused rather than injected on the assumption that its PID still holds
// the process discovery saw.
func verifyTargetIdentity(target InjectionTarget) error {
	if target.StartTime == 0 || target.Process == nil {
		return &JavaInjectError{Message: fmt.Sprintf("identity of process %d was not captured, refusing to inject", target.Pid)}
	}

	if err := target.Process.Alive(); err != nil {
		return &JavaInjectError{Message: fmt.Sprintf("cannot confirm identity of process %d: %s", target.Pid, err)}
	}

	return nil
}

func (i *JavaInjector) makeAttacher(attachID int64) jvmAttacher {
	if i.newAttacher != nil {
		return i.newAttacher(i.log, attachID, i.runIfCurrentAttach)
	}
	return jvm.NewJAttacher(i.log, attachID, i.runIfCurrentAttach)
}

// NewExecutable injects the Java agent into target. The attach deadline is
// derived from ctx. Cancellation aborts any active response read and joins the
// attach goroutine before returning.
func (i *JavaInjector) NewExecutable(ctx context.Context, target InjectionTarget) error {
	if target.Type != svc.InstrumentableJava {
		return nil
	}

	// Nothing should signal a JVM once the caller has given up.
	if err := ctx.Err(); err != nil {
		return err
	}

	// Injection is queued by PID and can start long after discovery, so the
	// process must be proven to be the one we discovered before we touch it.
	if err := verifyTargetIdentity(target); err != nil {
		return err
	}

	agentOpts := i.attachOpts(target.RuntimeMetricsEnabled)
	attachID := i.nextAttachID()

	ctx, cancel := context.WithTimeout(ctx, i.cfg.Java.Timeout)
	defer cancel()

	// Channel to receive the result
	type result struct {
		attached bool
		err      error
	}

	resultChan := make(chan result, 1)

	attacher := i.makeAttacher(attachID)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// We need to call Terminate here even though init may not have
	// happened, to ensure the case when the JVM never responds and
	// we've terminated with a timeout. Terminate() is idempotent.
	defer func() {
		if err := attacher.Terminate(); err != nil {
			i.log.Warn("error on JVM attach cleanup", "error", err)
		}
	}()

	// Run the attach procedure in a goroutine, so that we can terminate on stuck attach
	go func() {
		defer func() {
			if r := recover(); r != nil {
				resultChan <- result{err: &JavaInjectError{Message: "attach failed"}}
			}
		}()

		ok, jdk8, err := i.verifyJVMVersion(ctx, attacher, target.Process, target.Pid)
		if errors.Is(err, jvm.ErrSignalWithheld) {
			resultChan <- result{err: &JavaInjectError{Message: err.Error(), Cause: err}}
			return
		}
		if !ok {
			resultChan <- result{err: &JavaInjectError{Message: "unsupported Java version for OpenTelemetry eBPF instrumentation"}}
			return
		}

		var loaded bool
		if jdk8 {
			loaded, err = i.jdkAgentAlreadyLoadedHotspot8(ctx, attacher, target.Process, target.Pid)
		} else {
			loaded, err = i.jdkAgentAlreadyLoaded(ctx, attacher, target.Process, target.Pid)
		}

		if err != nil {
			resultChan <- result{err: err}
			return
		}

		if loaded {
			checkPropagation := i.cfg.EBPF.ContextPropagation.HasHeaders() && supportsHeaderPropagation(i.log)
			if err := i.verifyLoadedAgent(ctx, attacher, target.Process, target.Pid, checkPropagation, jdk8); err != nil {
				resultChan <- result{err: err}
				return
			}

			i.log.Info("OpenTelemetry eBPF Java Agent already loaded, not reloading")
			resultChan <- result{attached: false}
			return
		}

		i.log.Info("injecting OpenTelemetry eBPF instrumentation for Java process", "pid", target.Pid)

		// The handshake above can block for the whole attach timeout, which is
		// long enough for the PID to be recycled before we write into the
		// target's root filesystem and load the agent.
		if err := verifyTargetIdentity(target); err != nil {
			resultChan <- result{err: err}
			return
		}
		if err := ctx.Err(); err != nil {
			resultChan <- result{err: err}
			return
		}

		root, err := target.Process.Open("root", unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			resultChan <- result{err: fmt.Errorf("opening root of process %d: %w", target.Pid, err)}
			return
		}
		rootPath := fmt.Sprintf("/proc/self/fd/%d", root.Fd())
		agentPath, err := i.copyAgent(rootPath, target.Pid, target.TempDirEnv)
		rootCloseErr := root.Close()
		if err != nil {
			i.log.Error("failed to extract java agent", "pid", target.Pid, "error", err)
			resultChan <- result{err: err}
			return
		}
		if rootCloseErr != nil {
			resultChan <- result{err: fmt.Errorf("closing root of process %d: %w", target.Pid, rootCloseErr)}
			return
		}

		if err = i.attachJDKAgent(ctx, attacher, target.Process, target.Pid, agentPath, agentOpts); err != nil {
			i.log.Error("couldn't attach OpenTelemetry eBPF Java Agent", "pid", target.Pid, "path", agentPath, "error", err)
			resultChan <- result{err: err}
			return
		}

		resultChan <- result{attached: true}
	}()

	// Wait for either completion or timeout
	select {
	case result := <-resultChan:
		return i.attachResultError(ctx, target.Pid, result.err)
	case <-ctx.Done():
		if err := attacher.Terminate(); err != nil {
			i.log.Warn("error terminating canceled JVM attach", "pid", target.Pid, "error", err)
		}
		// Cancellation closes an active response reader. Join the attach
		// goroutine before returning so the serialized worker owns the full
		// credential and filesystem lifetime, not just the outer call.
		<-resultChan
		return i.abortedAttachError(ctx, target.Pid)
	}
}

// attachResultError reports an attach error that arrived after ctx ended as
// the abort it is. Aborting the attach closes the response reader, which the
// attach goroutine reports as an unsupported JVM, and when that result and
// ctx.Done() are both ready the select in NewExecutable picks either.
func (i *JavaInjector) attachResultError(ctx context.Context, pid app.PID, err error) error {
	if err != nil && ctx.Err() != nil {
		return i.abortedAttachError(ctx, pid)
	}
	return err
}

func (i *JavaInjector) abortedAttachError(ctx context.Context, pid app.PID) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		i.log.Warn("java attach timed out", "timeout", i.cfg.Java.Timeout, "pid", pid)
		return &JavaInjectError{Message: "java attach timed out"}
	}
	i.log.Debug("java attach abandoned", "pid", pid, "error", ctx.Err())
	return &JavaInjectError{Message: "java attach canceled"}
}

func (i *JavaInjector) embeddedAgentVersion() string {
	if !i.agentVersionLazy {
		return i.agentVersion
	}

	i.agentVersionOnce.Do(func() {
		// A locally built or outdated agent JAR may carry no version marker. Injection still
		// works, we just cannot tell whether an agent already attached to a JVM is the one we
		// would inject.
		v, err := agentVersionFromJar(embeddedJavaAgentBytes)
		if err != nil {
			i.log.Debug("cannot read the embedded java agent version, compatibility checks are disabled", "error", err)
			return
		}
		i.agentVersion = v
	})

	return i.agentVersion
}

func ensureEmbeddedAgent() error {
	if len(embeddedJavaAgentBytes) == 0 || bytes.Equal(bytes.TrimSpace(embeddedJavaAgentBytes), javaAgentEmbedPlaceholderBytes) {
		return errors.New("embedded OBI java agent artifact is missing from this build; Java TLS telemetry generation will be disabled")
	}

	return nil
}

func (i *JavaInjector) copyAgent(root string, pid app.PID, tempDirEnv string) (string, error) {
	tempDir, err := i.findTempDir(root, tempDirEnv)
	if err != nil {
		return "", fmt.Errorf("error accessing temp directory: %w", err)
	}

	fullTempDir, ok := tempDirPath(root, tempDir)
	if !ok {
		return "", fmt.Errorf("invalid temp directory for injection: %q", tempDir)
	}

	i.log.Info("found injection directory for process", "pid", pid, "path", fullTempDir)

	agentPathHost := filepath.Join(fullTempDir, ObiJavaAgentFileName)

	source := bytes.NewReader(embeddedJavaAgentBytes)
	target, err := os.CreateTemp(fullTempDir, ObiJavaAgentFileName+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("unable to create target OBI java agent: %w", err)
	}
	tmpTargetPath := target.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpTargetPath)
		}
	}()

	if _, err = target.ReadFrom(source); err != nil {
		return "", fmt.Errorf("error writing java agent to target location: %w", err)
	}

	if err = target.Chmod(0o644); err != nil {
		return "", fmt.Errorf("error setting permissions on target OBI java agent: %w", err)
	}

	if err = target.Close(); err != nil {
		return "", fmt.Errorf("error closing target OBI java agent: %w", err)
	}

	if err = os.Rename(tmpTargetPath, agentPathHost); err != nil {
		return "", fmt.Errorf("unable to move target OBI java agent into place: %w", err)
	}
	cleanup = false

	agentPathContainer := filepath.Join(tempDir, ObiJavaAgentFileName)

	return agentPathContainer, nil
}

func returnCodeLine(line string) (bool, error) {
	if strings.Contains(line, "return code: 0") || strings.Contains(line, "ATTACH_ACK") {
		return true, nil
	} else if strings.Contains(line, "return code:") {
		return true, fmt.Errorf("error executing command for the JVM %s", line)
	}

	return false, nil
}

var supportsHeaderPropagation = ebpfcommon.SupportsJavaHTTP1Propagation

func (i *JavaInjector) attachOpts(runtimeMetricsEnabled bool) string {
	var opts []string
	if i.cfg.Java.Debug {
		opts = append(opts, "debug=true")
	}
	if i.cfg.Java.DebugInstrumentation {
		opts = append(opts, "debugBB=true")
	}
	switch {
	case !i.cfg.EBPF.ContextPropagation.HasHeaders():
		i.log.Debug("Java HTTPS HTTP/1.1 header injection disabled by propagation configuration",
			"api", "HttpClient.send/sendAsync, Apache HttpClient 4 doExecute", "configured_header_propagation", false, "effective", "disabled")
	case supportsHeaderPropagation(i.log):
		opts = append(opts, "httpHeaders=true")
	default:
		i.log.Warn("Java HTTPS HTTP/1.1 header injection unavailable: kernel write-user or atomic reservation support is unavailable",
			"api", "HttpClient.send/sendAsync, Apache HttpClient 4 doExecute", "configured_header_propagation", true, "effective", "unavailable")
	}
	if runtimeMetricsEnabled {
		opts = append(opts, "runtimeMetrics=true")
		opts = append(opts, fmt.Sprintf("runtimeMetricsIntervalNanos=%d",
			i.cfg.JVMRuntimeMetrics.SamplingInterval.Nanoseconds()))
	}

	if len(opts) == 0 {
		return ""
	}

	return "=" + strings.Join(opts, ",")
}

func (i *JavaInjector) attachJDKAgent(
	ctx context.Context,
	attacher jvmAttacher,
	process *procs.ProcessHandle,
	pid app.PID,
	path string,
	agentOpts string,
) error {
	attacher.Init()

	defer func() {
		if err := attacher.Cleanup(ctx); err != nil {
			slog.Warn("error on JVM attach cleanup", "error", err)
		}
	}()
	out, err := attacher.Attach(ctx, process, []string{"load", "instrument", "false", path + agentOpts}, false)
	if err != nil {
		i.log.Error("error executing command for the JVM", "pid", pid, "error", err)
		return err
	}

	defer out.Close()

	reader := bufio.NewReader(out)
	buf := bytes.Buffer{}
	for {
		b, err := reader.ReadByte()
		if err != nil {
			if err == io.EOF { // hotspot terminates with EOF
				_, err := returnCodeLine(buf.String())
				if err != nil {
					return err
				}
				break
			}
			return fmt.Errorf("error reading line %w", err)
		}

		buf.WriteByte(b)
		if b == '\n' {
			if end, err := returnCodeLine(buf.String()); end {
				return err
			}

			buf.Reset()
		} else if b == 0 { // j9 terminates with 0
			if end, err := returnCodeLine(buf.String()); end {
				return err
			}
			break
		}
	}

	return nil
}

func (i *JavaInjector) jdkAgentAlreadyLoaded(
	ctx context.Context,
	attacher jvmAttacher,
	process *procs.ProcessHandle,
	pid app.PID,
) (bool, error) {
	attacher.Init()

	defer func() {
		if err := attacher.Cleanup(ctx); err != nil {
			slog.Warn("error on JVM attach cleanup", "error", err)
		}
	}()
	// OpenJ9 doesn't support listing loaded classes
	out, err := attacher.Attach(ctx, process, []string{"jcmd", "VM.class_hierarchy"}, true)
	if err != nil {
		i.log.Error("error executing command for the JVM", "pid", pid, "error", err)
		return false, err
	}

	if out == nil {
		return false, nil
	}
	defer out.Close()

	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		s := scanner.Text()
		// We check for io.opentelemetry.obi.java.Agent/0x<address>
		if strings.Contains(s, "io.opentelemetry.obi.java.Agent/0x") {
			return true, nil
		}
	}

	if err := scanner.Err(); err != nil {
		i.log.Error("error reading JVM command output", "pid", pid, "error", err)
		return false, err
	}

	return false, nil
}

// Hotspot version 8 doesn't support VM.class_hierarchy, we use GC.class_histogram and look for the class itself
// without the address
func (i *JavaInjector) jdkAgentAlreadyLoadedHotspot8(
	ctx context.Context,
	attacher jvmAttacher,
	process *procs.ProcessHandle,
	pid app.PID,
) (bool, error) {
	attacher.Init()

	defer func() {
		if err := attacher.Cleanup(ctx); err != nil {
			slog.Warn("error on JVM attach cleanup", "error", err)
		}
	}()
	// OpenJ9 doesn't support listing loaded classes
	out, err := attacher.Attach(ctx, process, []string{"jcmd", "GC.class_histogram"}, true)
	if err != nil {
		i.log.Error("error executing command for the JVM", "pid", pid, "error", err)
		return false, err
	}

	if out == nil {
		return false, nil
	}
	defer out.Close()

	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		s := scanner.Text()
		// We check for io.opentelemetry.obi.java.Agent
		if strings.Contains(s, "io.opentelemetry.obi.java.Agent") {
			return true, nil
		}
	}

	if err := scanner.Err(); err != nil {
		i.log.Error("error reading JVM command output", "pid", pid, "error", err)
		return false, err
	}

	return false, nil
}

// verifyLoadedAgent checks the version and optional HttpClient capability in one
// JVM properties response. A loaded agent cannot be upgraded without a restart.
func (i *JavaInjector) verifyLoadedAgent(
	ctx context.Context,
	attacher jvmAttacher,
	process *procs.ProcessHandle,
	pid app.PID,
	checkPropagation, jdk8 bool,
) error {
	agentVersion := i.embeddedAgentVersion()
	if agentVersion == "" && !checkPropagation {
		return nil
	}

	version, capability, asyncCapability, apacheCapability, err := i.loadedAgentProperties(ctx, attacher, process, pid)
	if agentVersion != "" {
		if err != nil {
			return err
		}
		if err := i.verifyAgentVersion(pid, version); err != nil {
			return err
		}
	}
	if checkPropagation && !jdk8 && (err != nil || capability != "true") {
		i.log.Warn("HTTPS HttpClient header propagation unavailable in the loaded Java agent; restart the JVM with a supported runtime and header propagation enabled to activate it",
			"pid", pid, "error", err)
	}
	if checkPropagation && !jdk8 {
		if err != nil || asyncCapability != "true" {
			i.log.Warn("HTTPS HttpClient.sendAsync header propagation unavailable in the loaded Java agent; restart the JVM with a supported runtime and header propagation enabled to activate it",
				"pid", pid, "configured_header_propagation", true, "effective", "unavailable", "protocol", "HTTP/1.1", "error", err)
		} else {
			i.log.Debug("HTTPS HttpClient.sendAsync header injection path available; individual requests may still be excluded or skipped",
				"pid", pid, "configured_header_propagation", true, "effective", "available", "protocol", "HTTP/1.1")
		}
	}
	if checkPropagation {
		switch apacheCapability {
		case "available":
			i.log.Debug("Apache HttpClient 4 HTTPS HTTP/1.1 header injection path available; individual requests may still be excluded or skipped",
				"pid", pid, "configured_header_propagation", true, "effective", "available")
		case "not-loaded":
			i.log.Debug("Apache HttpClient 4 propagation hooks have not loaded; client presence and effective capability are unknown", "pid", pid, "effective", "unknown")
		default:
			i.log.Warn("Apache HttpClient 4 HTTPS HTTP/1.1 header propagation unavailable; check the agent capability property and restart the JVM if the agent is older or propagation was disabled at attachment",
				"pid", pid, "configured_header_propagation", true, "effective", "unavailable", "reason", apacheCapability, "error", err)
		}
	}
	return nil
}

func (i *JavaInjector) verifyAgentVersion(pid app.PID, loadedVersion string) error {
	expectedVersion := i.embeddedAgentVersion()
	if loadedVersion == expectedVersion {
		return nil
	}

	// Agents older than the version marker publish no version at all.
	if loadedVersion == "" {
		loadedVersion = "unknown"
	}

	i.log.Error("the JVM already runs an incompatible OpenTelemetry eBPF Java Agent, restart the process to instrument it with this OBI version",
		"pid", pid, "loadedVersion", loadedVersion, "expectedVersion", expectedVersion)

	return &JavaInjectError{
		Message: fmt.Sprintf("incompatible OpenTelemetry eBPF Java Agent already loaded: version %s, expected %s", loadedVersion, expectedVersion),
	}
}

func (i *JavaInjector) loadedAgentProperties(
	ctx context.Context,
	attacher jvmAttacher,
	process *procs.ProcessHandle,
	pid app.PID,
) (string, string, string, string, error) {
	attacher.Init()

	defer func() {
		if err := attacher.Cleanup(ctx); err != nil {
			slog.Warn("error on JVM attach cleanup", "error", err)
		}
	}()
	// OpenJ9 doesn't answer jcmd queries, but we only get here after a probe that uses them
	out, err := attacher.Attach(ctx, process, []string{"jcmd", "VM.system_properties"}, true)
	if err != nil {
		i.log.Error("error executing command for the JVM", "pid", pid, "error", err)
		return "", "", "", "", err
	}

	if out == nil {
		return "", "", "", "", nil
	}
	defer out.Close()

	properties, err := io.ReadAll(out)
	if err != nil {
		return "", "", "", "", err
	}
	version, err := javaProperty(bytes.NewReader(properties), agentVersionProperty)
	if err != nil {
		return "", "", "", "", err
	}
	capability, err := javaProperty(bytes.NewReader(properties), httpClientPropagationProperty)
	if err != nil {
		return version, "", "", "", err
	}
	asyncCapability, err := javaProperty(bytes.NewReader(properties), httpClientAsyncPropagationProperty)
	if err != nil {
		return version, capability, "", "", err
	}
	apacheCapability, err := javaProperty(bytes.NewReader(properties), apache4PropagationProperty)
	return version, capability, asyncCapability, apacheCapability, err
}

func (i *JavaInjector) verifyJVMVersion(
	ctx context.Context,
	attacher jvmAttacher,
	process *procs.ProcessHandle,
	pid app.PID,
) (bool, bool, error) {
	attacher.Init()

	defer func() {
		if err := attacher.Cleanup(ctx); err != nil {
			slog.Warn("error on JVM attach cleanup", "error", err)
		}
	}()
	// OpenJ9 doesn't support VM.version command
	out, err := attacher.Attach(ctx, process, []string{"jcmd", "VM.version"}, true)
	if err != nil {
		// A withheld signal is a decision, not a failure to reach the JVM, and
		// the caller reports it on its own.
		if !errors.Is(err, jvm.ErrSignalWithheld) {
			i.log.Error("error executing command for the JVM", "pid", pid, "error", err)
		}

		return false, false, err
	}

	if out == nil {
		return true, false, nil
	}
	defer out.Close()

	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "JDK ") {
			// JDK 8 is special, failing to properly detect it can cause errors in applications if they are
			// loaded more than once
			return !strings.HasPrefix(line, "JDK 28"), strings.HasPrefix(line, "JDK 8"), nil
		}
	}
	if err := scanner.Err(); err != nil {
		i.log.Error("error reading from scanner", "error", err)
	}

	return false, false, nil
}
