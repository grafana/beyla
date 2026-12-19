// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package nvml // import "go.opentelemetry.io/obi/pkg/internal/nvml"

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

const (
	helperName = "obi-nvml-helper"

	// The child process receives the helper as its first inherited file, which is descriptor 3.
	helperPath = "/proc/self/fd/3"

	// The init process of the host, which names the dynamic loader of the host.
	hostInit = "/proc/1/exe"

	// Covers hosts where the NVIDIA driver is installed after OBI starts.
	restartDelay = time.Minute
)

// Empty when OBI was compiled before make nvml-helper-build built the helper.
var embeddedHelper, _ = embeddedFiles.ReadFile(path.Join("embedded", runtime.GOARCH, helperName))

// The helper is dynamically linked, and the loader it names is the one of the
// system that built it, such as musl on Alpine. OBI runs it with the loader of
// the host instead, which loads the C library of the host that NVML needs.
var hostLoader = func() (string, error) { return interpreter(hostInit) }

// Run executes the embedded NVML helper and passes each sample it reports to
// handle, until ctx is done. The helper is started again when it exits, after
// stopped is called.
func Run(ctx context.Context, cfg RunnerConfig, handle func(sample.Sample), stopped func()) {
	log := slog.With("component", "nvml.Runner")

	if len(embeddedHelper) == 0 {
		log.Error("this OBI build does not embed the NVML helper, the metrics of the NVIDIA GPUs are unavailable")
		return
	}

	// Each error is logged when it appears, and again if it comes back after it cleared.
	reportedDeviceErrors := map[string]bool{}
	handleAndReport := func(s sample.Sample) {
		current := make(map[string]bool, len(s.DeviceErrors))
		for _, deviceErr := range s.DeviceErrors {
			current[deviceErr] = true
			if !reportedDeviceErrors[deviceErr] {
				log.Warn("an NVIDIA GPU cannot be read, it is tried again at every sample", "error", deviceErr)
			}
		}
		reportedDeviceErrors = current
		handle(s)
	}

	reportedNoLibrary := false
	for {
		err := runOnce(ctx, cfg, handleAndReport)
		if ctx.Err() != nil {
			return
		}

		stopped()

		switch {
		case !noLibrary(err):
			log.Warn("NVML helper stopped, it will be restarted", "error", err, "delay", restartDelay)
		case cfg.DriverRoot != "":
			// The driver is where the configuration says it is, or nowhere.
			log.Warn("no NVIDIA driver in the configured driver root", "driver_root", cfg.DriverRoot, "error", err)
		case !reportedNoLibrary:
			// Expected on the hosts of a cluster that have no NVIDIA GPU.
			log.Info("no NVIDIA driver found, the metrics of the NVIDIA GPUs wait for one", "error", err)
			reportedNoLibrary = true
		default:
			log.Debug("still no NVIDIA driver", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(restartDelay):
		}
	}
}

func runOnce(ctx context.Context, cfg RunnerConfig, handle func(sample.Sample)) error {
	// The kernel sends Pdeathsig when the thread that started the helper exits,
	// not the process, and OBI ends the threads it switches to other
	// namespaces. Holding the thread until the helper is reaped keeps it alive.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	loader, err := hostLoader()
	if err != nil {
		return fmt.Errorf("finding the dynamic loader of the host: %w", err)
	}

	helper, err := helperFile()
	if err != nil {
		return err
	}
	defer helper.Close()

	// The loader path is that of the host, so it resolves inside the root of the host.
	cmd := exec.CommandContext(ctx, loader, helperPath, "-interval", cfg.Interval.String(), "-driver-root", cfg.DriverRoot)
	cmd.Args[0] = helperName
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{helper}
	// The helper needs the loader, the C library and the NVIDIA library of the host.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Chroot:    cfg.HostRoot,
		Pdeathsig: syscall.SIGKILL,
	}

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("creating the NVML helper output pipe: %w", err)
	}

	// Discovery can see the helper as soon as it is forked, before its PID is known.
	starting.Add(1)
	err = cmd.Start()
	if err == nil {
		running.Store(cmd.Process.Pid, struct{}{})
	}
	starting.Add(-1)

	if err != nil {
		return fmt.Errorf("starting the NVML helper in %s: %w", cfg.HostRoot, err)
	}

	defer running.Delete(cmd.Process.Pid)

	readErr := readSamples(stdout, handle)
	if readErr != nil {
		// Nothing reads what the helper writes from here on, so it would block
		// on a full pipe and never exit.
		_ = cmd.Process.Kill()
	}

	waitErr := cmd.Wait()

	switch {
	case readErr != nil:
		return readErr
	case waitErr != nil:
		return fmt.Errorf("%w: %s", waitErr, bytes.TrimSpace(stderr.Bytes()))
	}

	return nil
}

// interpreter returns the dynamic loader that the executable at path names.
func interpreter(path string) (string, error) {
	file, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	for _, prog := range file.Progs {
		if prog.Type != elf.PT_INTERP {
			continue
		}

		name, err := io.ReadAll(prog.Open())
		if err != nil {
			return "", fmt.Errorf("reading the loader that %s names: %w", path, err)
		}

		return strings.TrimRight(string(name), "\x00"), nil
	}

	return "", fmt.Errorf("%s is statically linked and names no loader", path)
}

func noLibrary(err error) bool {
	var exitErr *exec.ExitError

	return errors.As(err, &exitErr) && exitErr.ExitCode() == sample.ExitNoLibrary
}

// helperFile copies the embedded helper to an anonymous in-memory file, so
// that it can be executed without writing it to the host filesystem.
func helperFile() (*os.File, error) {
	fd, err := unix.MemfdCreate(helperName, unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("creating the NVML helper file: %w", err)
	}

	file := os.NewFile(uintptr(fd), helperName)
	if _, err := file.Write(embeddedHelper); err != nil {
		return nil, errors.Join(fmt.Errorf("writing the NVML helper file: %w", err), file.Close())
	}

	return file, nil
}
