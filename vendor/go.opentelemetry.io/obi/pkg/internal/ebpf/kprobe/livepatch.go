// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
)

var kernelProbes = &probeMonitor{
	patchDir: "/sys/kernel/livepatch", kallsyms: "/proc/kallsyms", interval: 30 * time.Second,
}

type probeMonitor struct {
	patchDir string
	kallsyms string
	interval time.Duration

	mu     sync.Mutex
	probes map[*watchedProbe]bool
	stop   chan struct{}
}

type watchedProbe struct {
	monitor *probeMonitor
	symbol  string
	ret     bool
	program *ebpf.Program
	links   map[string]io.Closer

	updateFailed bool
	once         sync.Once
	closeErr     error
}

func (m *probeMonitor) attachResolved(
	symbol string, prog *ebpf.Program, ret bool, symbols kallsyms,
	attach func(string, *ebpf.Program, bool) (io.Closer, error),
) (io.Closer, error) {
	targets, err := symbols.targets(symbol, m.patchDir)
	if err != nil {
		return nil, err
	}

	if len(targets) == 1 && targets[0] == symbol {
		return attach(symbol, prog, ret)
	}

	// The caller can close its program while the monitor still needs to move the probe.
	clone, err := prog.Clone()
	if err != nil {
		return nil, err
	}
	p := &watchedProbe{monitor: m, symbol: symbol, ret: ret, program: clone, links: map[string]io.Closer{}}
	if err := p.attachMissing(targets, attach); err != nil {
		return nil, errors.Join(err, p.closeExcept(nil), clone.Close())
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.probes) == 0 {
		m.probes = map[*watchedProbe]bool{}
		m.stop = make(chan struct{})
		go m.watch(m.stop)
	}

	m.probes[p] = true

	return p, nil
}

func (m *probeMonitor) unwatch(p *watchedProbe) error {
	if !m.probes[p] {
		return nil
	}

	delete(m.probes, p)

	if len(m.probes) == 0 {
		close(m.stop)
	}

	return p.program.Close()
}

func (p *watchedProbe) Close() error {
	p.once.Do(func() {
		m := p.monitor

		m.mu.Lock()
		defer m.mu.Unlock()

		p.closeErr = errors.Join(m.unwatch(p), p.closeExcept(nil))
	})

	return p.closeErr
}

func (m *probeMonitor) watch(stop <-chan struct{}) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if err := m.scan(); err != nil {
				slog.Debug("scanning kernel livepatches", "error", err)
			}
		}
	}
}

func (m *probeMonitor) scan() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.probes) == 0 {
		return nil
	}
	wanted := map[string]bool{}
	for p := range m.probes {
		wanted[p.symbol] = true
	}
	symbols, err := readSymbols(m.kallsyms, wanted)
	if err != nil {
		return err
	}

	var discoveryErr error
	for p := range m.probes {
		targets, err := symbols.targets(p.symbol, m.patchDir)
		if err != nil {
			p.report(err)
			discoveryErr = errors.Join(discoveryErr, err)
			continue
		}
		p.report(p.update(targets))
	}
	return discoveryErr
}

func (p *watchedProbe) update(targets []string) error {
	var err error
	if len(targets) == 0 {
		if len(p.links) == 0 {
			return nil
		}
		// Release the retired modules so they can unload, then try the original name once.
		err = p.closeExcept(nil)
		targets = []string{p.symbol}
	}

	if attachErr := p.attachMissing(targets, attachTarget); attachErr != nil {
		return errors.Join(attachErr, err)
	}

	err = errors.Join(err, p.closeExcept(targets))
	if p.links[p.symbol] != nil {
		err = errors.Join(err, p.monitor.unwatch(p))
	}

	return err
}

func (p *watchedProbe) attachMissing(targets []string, attach func(string, *ebpf.Program, bool) (io.Closer, error)) error {
	for _, target := range targets {
		if p.links[target] != nil {
			continue
		}

		link, err := attach(target, p.program, p.ret)
		if err != nil {
			return err
		}

		p.links[target] = link
	}

	return nil
}

func (p *watchedProbe) closeExcept(keep []string) error {
	var err error
	for target, link := range p.links {
		if !slices.Contains(keep, target) {
			err = errors.Join(err, link.Close())
			delete(p.links, target)
		}
	}

	return err
}

func (p *watchedProbe) report(err error) {
	if err != nil && !p.updateFailed {
		slog.Warn("updating livepatch kprobe", "symbol", p.symbol, "return", p.ret, "error", err)
	}
	p.updateFailed = err != nil
}

func activeLivepatches(root, symbol string) ([]string, error) {
	patches, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}

	var active []string
	for _, patch := range patches {
		if !patch.IsDir() {
			continue
		}

		dir := filepath.Join(root, patch.Name())

		// A unique vmlinux symbol is the first occurrence in the livepatch ABI.
		_, err := os.Stat(filepath.Join(dir, "vmlinux", symbol+",1"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, err
		}

		transition, err := patchAttribute(dir, "transition")
		if err != nil {
			return nil, err
		}

		if transition != 0 {
			continue
		}

		enabled, err := patchAttribute(dir, "enabled")
		if err != nil {
			return nil, err
		}

		if enabled == 1 {
			active = append(active, patch.Name())
		}
	}

	if len(active) <= 1 {
		return active, nil
	}

	var top []string
	var highest int
	for _, module := range active {
		order, err := patchAttribute(filepath.Join(root, module), "stack_order")
		if errors.Is(err, os.ErrNotExist) {
			// Older kernels still dispatch each call to just one replacement.
			return active, nil
		}
		if err != nil {
			return nil, fmt.Errorf("cannot order livepatches for %q: %w", symbol, err)
		}

		if order > highest {
			highest = order
			top = []string{module}
		}
	}

	return top, nil
}

func patchAttribute(dir, name string) (int, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, err
	}

	return strconv.Atoi(strings.TrimSpace(string(b)))
}
