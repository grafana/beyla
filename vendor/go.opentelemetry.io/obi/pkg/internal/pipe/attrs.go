// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pipe // import "go.opentelemetry.io/obi/pkg/internal/pipe"

import (
	"encoding/binary"
	"net"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

// IPAddr encodes v4 and v6 IPs with a fixed length.
// IPv4 addresses are encoded as IPv6 addresses with prefix ::ffff/96
// as described in https://datatracker.ietf.org/doc/html/rfc4038#section-4.2
// (same behavior as Go's net.IP type)
type IPAddr [net.IPv6len]uint8

type CommonAttrs struct {
	SrcPort uint16
	DstPort uint16

	SrcAddr IPAddr
	DstAddr IPAddr
	// SrcName and DstName might be set from several sources along the processing/decoration pipeline:
	// - K8s entity
	// - Host name
	// - IP
	SrcName string
	DstName string

	// SrcZone and DstZone represent the Cloud availability zones of the source and destination
	SrcZone string
	DstZone string

	// SrcCgroupID and SrcPID identify the process that owns the local socket, when the tracer
	// knows it. SrcPID is numbered by OBI's /proc, 0 when unknown. SrcStartNs is when that
	// process was recorded (CLOCK_MONOTONIC): a process started later only reused the pid.
	SrcCgroupID uint64
	SrcPID      uint32
	SrcStartNs  uint64

	// OBIIP provides information about the source of the flow (the Agent that traced it)
	OBIIP    string
	Metadata map[attr.Name]string
}

// IP returns the net.IP equivalent object
func (ia *IPAddr) IP() net.IP {
	return ia[:]
}

// IntEncodeV4 encodes an IPv4 address as an integer (in network encoding, big endian).
// It assumes that the passed IP is already IPv4. Otherwise it would just encode the
// last 4 bytes of an IPv6 address
func (ia *IPAddr) IntEncodeV4() uint32 {
	return binary.BigEndian.Uint32(ia[net.IPv6len-net.IPv4len : net.IPv6len])
}

func (ia *IPAddr) MarshalJSON() ([]byte, error) {
	return []byte(`"` + ia.IP().String() + `"`), nil
}
