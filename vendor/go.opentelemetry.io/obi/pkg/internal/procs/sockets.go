// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

// TCP connection states, as numbered in /proc/net/tcp.
const (
	TCPEstablished = 1
	TCPSynSent     = 2
	TCPListen      = 10
)

// SocketFD is a file descriptor of a process that refers to a socket.
type SocketFD struct {
	FD    int
	Inode uint64
}

// Socket is a TCP or UDP socket that a process holds open.
type Socket struct {
	LocalAddr netip.Addr
	LocalPort uint16
	Listening bool
}

func SocketFDs(pid app.PID) ([]SocketFD, error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return nil, err
	}

	sockets := make([]SocketFD, 0, len(entries))
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if inode, ok := SocketInode(pid, fd); ok {
			sockets = append(sockets, SocketFD{FD: fd, Inode: inode})
		}
	}

	return sockets, nil
}

// SocketInode returns the inode of the socket the process's descriptor refers to, false for anything else.
func SocketInode(pid app.PID, fd int) (uint64, bool) {
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if err != nil {
		return 0, false
	}

	inode, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return 0, false
	}

	ino, err := strconv.ParseUint(strings.TrimSuffix(inode, "]"), 10, 64)
	return ino, err == nil
}

// Sockets lists the IPv4 and IPv6 TCP and UDP sockets of the process.
func Sockets(pid app.PID) ([]Socket, error) {
	fds, err := SocketFDs(pid)
	// a process whose descriptors can't be read is reported without sockets
	if err != nil || len(fds) == 0 {
		return nil, nil
	}
	inodes := make(map[uint64]struct{}, len(fds))
	for _, fd := range fds {
		inodes[fd.Inode] = struct{}{}
	}

	fs, err := procfs.NewFS(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return nil, err
	}
	tcp, err := readSocketTables(fs.NetTCP, fs.NetTCP6)
	if err != nil {
		return nil, err
	}
	udp, err := readSocketTables(fs.NetUDP, fs.NetUDP6)
	if err != nil {
		return nil, err
	}

	var sockets []Socket
	tables := []struct {
		lines procfs.NetTCP
		tcp   bool
	}{{lines: tcp, tcp: true}, {lines: procfs.NetTCP(udp)}}
	for _, table := range tables {
		for _, line := range table.lines {
			if _, ok := inodes[line.Inode]; !ok {
				continue
			}
			addr, _ := netip.AddrFromSlice(line.LocalAddr)
			sockets = append(sockets, Socket{
				LocalAddr: addr,
				LocalPort: uint16(line.LocalPort),
				Listening: table.tcp && line.St == TCPListen,
			})
		}
	}

	return sockets, nil
}

// NetTCP reads the IPv4 and IPv6 TCP tables of the process's network namespace.
func NetTCP(pid app.PID) (procfs.NetTCP, error) {
	fs, err := procfs.NewFS(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return nil, err
	}
	return readSocketTables(fs.NetTCP, fs.NetTCP6)
}

func readSocketTables[T ~[]E, E any](reads ...func() (T, error)) (T, error) {
	var all T
	for _, read := range reads {
		lines, err := read()
		// a namespace without IPv6 has no tcp6 or udp6 table, and an exited process has none at all
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		all = append(all, lines...)
	}
	return all, nil
}
