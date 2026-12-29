// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package xdp // import "go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/xdp"

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	convenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
)

const (
	// const defined in bpf/common/globals.h as "volatile const"
	gBpfDebug = "g_bpf_debug"
)

var attachXDP = link.AttachXDP

// tracer represents the main structure for DNS response tracking.
type tracer struct {
	bpfObjects *BpfObjects
	links      []*link.Link
	ringbuf    *ringbuf.Reader
}

func (t *tracer) Close() error {
	if t.bpfObjects != nil {
		t.bpfObjects.Close()
		t.bpfObjects = nil
	}

	for _, link := range t.links {
		(*link).Close()
	}

	t.links = nil

	if t.ringbuf != nil {
		t.ringbuf.Close()
	}

	return nil
}

// newTracer creates and initializes a new DNS response tracer.
// It loads the BPF program, attaches it to network interfaces, and sets up the ring buffer.
// Returns an error if any step fails.
func newTracer(ebpfCfg *config.EBPFTracer) (*tracer, error) {
	objects := BpfObjects{}
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("loading BPF data: %w", err)
	}

	convenience.SetupMapSizes(spec, ebpfCfg.MapsConfig.GlobalScaleFactor)

	sharedMaps := map[string]*ebpf.Map{}
	var mu sync.Mutex
	if err := convenience.LoadSpec(spec, &objects, map[string]any{
		gBpfDebug: ebpfCfg.BpfDebug,
	}, sharedMaps, &mu, "", nil); err != nil {
		return nil, err
	}

	tracer := tracer{bpfObjects: &objects}

	ifaces := ifacesToAttach()

	if len(ifaces) == 0 {
		return nil, errors.New("no interfaces to attach")
	}

	tracer.links = attachToInterfaces(tracer.bpfObjects.DnsResponseTracker, ifaces)

	if len(tracer.links) == 0 {
		_ = tracer.Close()
		return nil, errors.New("XDP program attached to no interface")
	}

	tracer.ringbuf, err = ringbuf.NewReader(tracer.bpfObjects.RingBuffer)
	if err != nil {
		_ = tracer.Close()
		return nil, fmt.Errorf("creating ringbuffer reader: %w", err)
	}
	return &tracer, nil
}

// With no mode flag the kernel picks driver mode, which drivers can refuse (for example veth and
// ENA above about 3.5 KB MTU) without returning the reason to the caller, so each failure is logged
// with the interface MTU.
func attachToInterfaces(prog *ebpf.Program, ifaces []net.Interface) []*link.Link {
	log := log()

	var links []*link.Link
	attached := make([]string, 0, len(ifaces))

	for i := range ifaces {
		l, err := attachXDP(link.XDPOptions{
			Program:   prog,
			Interface: ifaces[i].Index,
		})
		if err != nil {
			log.Warn("failed to attach XDP program to interface, DNS answers received on it are missed "+
				"and some hostnames may be reported as IP addresses",
				"interface", ifaces[i].Name, "mtu", ifaces[i].MTU, "error", err)
			continue
		}

		links = append(links, &l)
		attached = append(attached, ifaces[i].Name)
	}

	if len(attached) > 0 {
		log.Debug("attached XDP program to network interfaces",
			"interfaces", attached, "attached", len(attached), "tried", len(ifaces))
	}

	return links
}

// ifacesToAttach returns a list of network interfaces that should be monitored.
// It filters out virtual interfaces like Docker bridges and loopback interfaces.
// TODO: connect to neto11y interface attachers
func ifacesToAttach() []net.Interface {
	ifaces, err := net.Interfaces()

	if len(ifaces) == 0 || err != nil {
		return nil
	}

	ret := make([]net.Interface, 0, len(ifaces))

	for i := range ifaces {
		if !isVirtualInterface(ifaces[i].Name) {
			ret = append(ret, ifaces[i])
		}
	}

	return ret
}

// isVirtualInterface checks if a network interface name matches known virtual interface patterns.
// It filters out Docker-related interfaces, virtual Ethernet interfaces, and loopback interfaces.
func isVirtualInterface(name string) bool {
	virtualPatterns := []string{
		"br-",    // Docker bridge interfaces
		"veth",   // Docker virtual Ethernet interfaces
		"docker", // Docker default bridge
		"lo",     // Loopback interface
	}

	for _, pattern := range virtualPatterns {
		if strings.HasPrefix(name, pattern) {
			return true
		}
	}

	return false
}
