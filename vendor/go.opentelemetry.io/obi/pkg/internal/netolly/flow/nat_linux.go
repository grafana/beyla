// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/netns"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

var errMalformedNetlink = errors.New("malformed netlink message")

// listConntrack reads the conntrack table of the host network namespace, where the node translates addresses.
func listConntrack(add func(conntrackEntry)) error {
	buf := make([]byte, nl.RECEIVE_BUFFER_SIZE)
	return netns.WithNetNS(1, func() error {
		for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
			if err := dumpConntrack(family, buf, add); err != nil {
				return fmt.Errorf("listing conntrack table (family %d): %w", family, err)
			}
		}
		return nil
	})
}

// dumpConntrack sends the request of netlink.ConntrackTableList, but receives the answer into buf: the
// library copies every datagram and allocates for every attribute of every entry.
func dumpConntrack(family netlink.InetFamily, buf []byte, add func(conntrackEntry)) error {
	fd, pid, err := openNetfilterSocket()
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	req := nl.NewNetlinkRequest(int(netlink.ConntrackTable)<<8|nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP)
	req.AddData(&nl.Nfgenmsg{NfgenFamily: uint8(family), Version: nl.NFNETLINK_V0})
	if err := unix.Sendto(fd, req.Serialize(), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	dump := conntrackDump{seq: req.Seq, pid: pid, add: add}
	for {
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_TRUNC)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		// with MSG_TRUNC, n is the size of the whole datagram
		if n > len(buf) {
			return fmt.Errorf("netlink datagram of %d bytes doesn't fit in %d", n, len(buf))
		}
		if n < unix.NLMSG_HDRLEN {
			return errMalformedNetlink
		}
		if sender, ok := from.(*unix.SockaddrNetlink); !ok || sender.Pid != nl.PidKernel {
			return fmt.Errorf("netlink datagram from %v instead of the kernel", from)
		}

		if done, err := dump.read(buf[:n]); done || err != nil {
			return dump.result(err)
		}
	}
}

// openNetfilterSocket returns a socket like the library's, with its receive timeout, and its port ID.
func openNetfilterSocket() (int, uint32, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, 0, err
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &nl.SocketTimeoutTv); err != nil {
		unix.Close(fd)
		return 0, 0, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return 0, 0, err
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		unix.Close(fd)
		return 0, 0, err
	}
	self, ok := local.(*unix.SockaddrNetlink)
	if !ok {
		unix.Close(fd)
		return 0, 0, fmt.Errorf("netlink socket bound to %T", local)
	}
	return fd, self.Pid, nil
}

// conntrackDump follows the answer to a dump request as nl.NetlinkRequest.ExecuteIter does.
type conntrackDump struct {
	seq         uint32
	pid         uint32
	interrupted bool
	add         func(conntrackEntry)
}

// read handles the messages of a datagram, and reports whether the dump has ended.
func (d *conntrackDump) read(msgs []byte) (bool, error) {
	for len(msgs) >= unix.NLMSG_HDRLEN {
		header, payload, rest, err := nextMessage(msgs)
		if err != nil {
			return false, err
		}
		msgs = rest

		if header.Seq != d.seq {
			return false, fmt.Errorf("netlink message with sequence number %d, expected %d", header.Seq, d.seq)
		}
		if header.Pid != d.pid {
			continue
		}
		if header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			d.interrupted = true
		}

		if header.Type == unix.NLMSG_DONE || header.Type == unix.NLMSG_ERROR {
			return true, dumpError(header.Type, payload)
		}
		if e, ok := parseConntrackEntry(payload); ok {
			d.add(e)
		}
		if header.Flags&unix.NLM_F_MULTI == 0 {
			return true, nil
		}
	}
	return false, nil
}

func (d *conntrackDump) result(err error) error {
	if err == nil && d.interrupted {
		return nl.ErrDumpInterrupted
	}
	return err
}

// nextMessage splits off the first message, as syscall.ParseNetlinkMessage does without allocating.
func nextMessage(b []byte) (unix.NlMsghdr, []byte, []byte, error) {
	header := unix.NlMsghdr{
		Len:   binary.NativeEndian.Uint32(b[0:4]),
		Type:  binary.NativeEndian.Uint16(b[4:6]),
		Flags: binary.NativeEndian.Uint16(b[6:8]),
		Seq:   binary.NativeEndian.Uint32(b[8:12]),
		Pid:   binary.NativeEndian.Uint32(b[12:16]),
	}
	length := int(header.Len)
	if length < unix.NLMSG_HDRLEN || length > len(b) {
		return header, nil, nil, errMalformedNetlink
	}
	return header, b[unix.NLMSG_HDRLEN:length], b[min(alignTo(length, unix.NLMSG_ALIGNTO), len(b)):], nil
}

// dumpError reads the error code that ends a dump, which a done message can omit.
func dumpError(typ uint16, payload []byte) error {
	if typ == unix.NLMSG_DONE && len(payload) == 0 {
		return nil
	}
	if len(payload) < binary.Size(int32(0)) {
		return errMalformedNetlink
	}
	if errno := int32(binary.NativeEndian.Uint32(payload)); errno != 0 {
		return syscall.Errno(-errno)
	}
	return nil
}

// parseConntrackEntry reads the payload of a ctnetlink message, after the netlink header.
func parseConntrackEntry(msg []byte) (conntrackEntry, bool) {
	if len(msg) < nl.SizeofNfgenmsg {
		return conntrackEntry{}, false
	}

	var e conntrackEntry
	var origOK, replyOK bool
	for typ, payload := range attributes(msg[nl.SizeofNfgenmsg:]) {
		switch typ {
		case nl.CTA_TUPLE_ORIG:
			e.orig, origOK = parseTuple(payload)
		case nl.CTA_TUPLE_REPLY:
			e.reply, replyOK = parseTuple(payload)
		}
	}
	return e, origOK && replyOK
}

func parseTuple(attrs []byte) (natTuple, bool) {
	var t natTuple
	var srcOK, dstOK bool
	for typ, payload := range attributes(attrs) {
		switch typ {
		case nl.CTA_TUPLE_IP:
			for ipType, ip := range attributes(payload) {
				switch ipType {
				case nl.CTA_IP_V4_SRC, nl.CTA_IP_V6_SRC:
					t.src, srcOK = ipAddr(ip)
				case nl.CTA_IP_V4_DST, nl.CTA_IP_V6_DST:
					t.dst, dstOK = ipAddr(ip)
				}
			}
		case nl.CTA_TUPLE_PROTO:
			for protoType, value := range attributes(payload) {
				switch {
				case protoType == nl.CTA_PROTO_NUM && len(value) == 1:
					t.proto = value[0]
				case protoType == nl.CTA_PROTO_SRC_PORT && len(value) == 2:
					t.srcPort = binary.BigEndian.Uint16(value)
				case protoType == nl.CTA_PROTO_DST_PORT && len(value) == 2:
					t.dstPort = binary.BigEndian.Uint16(value)
				}
			}
		}
	}
	return t, srcOK && dstOK
}

// ipAddr maps IPv4 addresses into IPv6, as flow records hold them.
func ipAddr(b []byte) (pipe.IPAddr, bool) {
	switch len(b) {
	case net.IPv4len:
		return netip.AddrFrom4([net.IPv4len]byte(b)).As16(), true
	case net.IPv6len:
		return pipe.IPAddr(b), true
	}
	return pipe.IPAddr{}, false
}

// attributes yields the type and payload of each netlink attribute, and stops at the first malformed one.
func attributes(b []byte) iter.Seq2[uint16, []byte] {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= unix.SizeofNlAttr {
			length := int(binary.NativeEndian.Uint16(b[0:2]))
			if length < unix.SizeofNlAttr || length > len(b) {
				return
			}
			typ := binary.NativeEndian.Uint16(b[2:4]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER)
			if !yield(typ, b[unix.SizeofNlAttr:length]) {
				return
			}
			b = b[min(alignTo(length, unix.NLA_ALIGNTO), len(b)):]
		}
	}
}

func alignTo(length, alignment int) int {
	return (length + alignment - 1) &^ (alignment - 1)
}
