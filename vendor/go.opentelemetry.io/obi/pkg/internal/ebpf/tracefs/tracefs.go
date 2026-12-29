// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package tracefs // import "go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/prometheus/procfs"
	"golang.org/x/sys/unix"
)

const traceFSEventName = "probe"

var findTraceFS = sync.OnceValues(func() (string, error) {
	mounts, err := procfs.GetMounts()
	if err == nil {
		if root := writableTraceFSMount(mounts); root != "" {
			return root, nil
		}
		for _, mount := range mounts {
			if mount.FSType == "debugfs" && mount.Root == "/" && mountIsWritable(mount) {
				root := filepath.Join(unescapeMountPath(mount.MountPoint), "tracing")
				if info, statErr := os.Stat(root); statErr == nil && info.IsDir() {
					return root, nil
				}
			}
		}
	}

	// this is a defensive measure against maybe /proc/self/mountinfo not being
	// ready or cannot be consumed. we try the usual suspects for tracefs/debugfs.
	for _, candidate := range []struct {
		path   string
		fsType int64
	}{
		{path: "/sys/kernel/tracing", fsType: unix.TRACEFS_MAGIC},
		{path: "/sys/kernel/debug/tracing", fsType: unix.TRACEFS_MAGIC},
		{path: "/sys/kernel/debug/tracing", fsType: unix.DEBUGFS_MAGIC},
	} {
		var stat unix.Statfs_t
		if statErr := unix.Statfs(candidate.path, &stat); statErr == nil &&
			stat.Type == candidate.fsType && stat.Flags&unix.ST_RDONLY == 0 {
			return candidate.path, nil
		}
	}

	if err != nil {
		return "", fmt.Errorf("finding tracefs mount: %w", err)
	}
	return "", errors.New("neither debugfs nor tracefs has a writable mount")
})

func writableTraceFSMount(mounts []*procfs.MountInfo) string {
	for _, mount := range mounts {
		if mount.FSType == "tracefs" && mount.Root == "/" && mountIsWritable(mount) {
			return unescapeMountPath(mount.MountPoint)
		}
	}
	return ""
}

func mountIsWritable(mount *procfs.MountInfo) bool {
	_, writable := mount.Options["rw"]
	return writable
}

func unescapeMountPath(path string) string {
	return strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	).Replace(path)
}

func Attach(prog *ebpf.Program, opts Options) (io.Closer, error) {
	return attach(prog, opts, attachTraceFSEvent)
}

func attach(prog *ebpf.Program, opts Options, attachEvent func(*ebpf.Program, Options, string, string, string) (*traceFSLink, error)) (io.Closer, error) {
	if opts.Type != Uprobe && opts.Type != Kprobe {
		return nil, fmt.Errorf("unsupported tracefs probe type: %q", opts.Type)
	}
	if len(opts.Targets) == 0 {
		return nil, errors.New("attaching through tracefs: no probe targets")
	}

	groupName, err := randomTraceFSGroup()
	if err != nil {
		return nil, err
	}
	links := make([]*traceFSLink, 0, len(opts.Targets))
	var group *traceFSEventGroup
	for i, target := range opts.Targets {
		link, err := attachEvent(prog, opts, target, groupName, fmt.Sprintf("%s_%d", traceFSEventName, i))
		if err != nil {
			if group != nil {
				return nil, errors.Join(err, (&traceFSLinks{links: links, group: group}).Close())
			}
			return nil, err
		}
		links = append(links, link)
		if group == nil {
			group = &traceFSEventGroup{eventsFile: link.event.eventsFile, name: groupName}
		}
	}

	fallbackUsed.Store(true)
	fallbackLogs[opts.Type].success.Do(func() {
		slog.Info("attached probe through tracefs", "probe_type", opts.Type)
	})

	return &traceFSLinks{links: links, group: group}, nil
}

func attachTraceFSEvent(
	prog *ebpf.Program,
	opts Options,
	target string,
	group string,
	name string,
) (*traceFSLink, error) {
	event, err := createTraceFSEvent(opts.Type, target, opts.Return, group, name)
	if err != nil {
		return nil, err
	}

	fd, err := openTraceFSPerfEvent(event.id, opts.PID)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("opening tracefs %s perf event: %w", opts.Type, err), event.Close())
	}
	closeOnError := func(attachErr error) (*traceFSLink, error) {
		return nil, errors.Join(attachErr, unix.Close(fd), event.Close())
	}

	linkFD := -1
	if opts.AttachMode == AttachModeLink {
		linkFD, err = createPerfEventLink(fd, prog, opts.Cookie)
	} else {
		err = unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD())
	}
	if err != nil {
		return closeOnError(fmt.Errorf("attaching BPF program to tracefs %s: %w", opts.Type, err))
	}
	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		if opts.AttachMode == AttachModeLink {
			err = errors.Join(err, unix.Close(linkFD))
		}
		return closeOnError(fmt.Errorf("enabling tracefs %s: %w", opts.Type, err))
	}

	return &traceFSLink{fd: fd, linkFD: linkFD, event: event}, nil
}

// Part of union bpf_attr: cilium/ebpf only sets the cookie of events that it opens itself
type perfEventLinkAttr struct {
	progFD     uint32
	targetFD   uint32
	attachType uint32
	flags      uint32
	cookie     uint64
}

func createPerfEventLink(eventFD int, prog *ebpf.Program, cookie uint64) (int, error) {
	attr := perfEventLinkAttr{
		progFD:     uint32(prog.FD()),
		targetFD:   uint32(eventFD),
		attachType: uint32(ebpf.AttachPerfEvent),
		cookie:     cookie,
	}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_LINK_CREATE, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	runtime.KeepAlive(prog)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

type traceFSEvent struct {
	id         uint64
	eventsFile string
	group      string
	name       string
	once       sync.Once
	err        error
}

func createTraceFSEvent(
	kind ProbeType,
	target string,
	ret bool,
	group string,
	name string,
) (*traceFSEvent, error) {
	root, err := findTraceFS()
	if err != nil {
		return nil, err
	}

	event := &traceFSEvent{
		eventsFile: filepath.Join(root, string(kind)+"_events"),
		group:      group,
		name:       name,
	}

	command := traceFSEventCommand(target, ret, event.group, event.name)
	if err := writeTraceFSCommand(event.eventsFile, command); err != nil {
		return nil, fmt.Errorf("creating tracefs %s %q: %w", kind, command, err)
	}

	idPath := filepath.Join(root, "events", event.group, event.name, "id")
	idText, err := os.ReadFile(idPath)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("reading tracefs %s ID: %w", kind, err), event.Close())
	}
	event.id, err = strconv.ParseUint(strings.TrimSpace(string(idText)), 10, 64)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("parsing tracefs %s ID: %w", kind, err), event.Close())
	}

	return event, nil
}

func randomTraceFSGroup() (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generating tracefs probe group: %w", err)
	}
	return fmt.Sprintf("obi_%x", suffix), nil
}

func traceFSEventCommand(target string, ret bool, group, name string) string {
	prefix := "p"
	if ret {
		prefix = "r"
	}
	return fmt.Sprintf("%s:%s/%s %s", prefix, group, name, target)
}

func writeTraceFSCommand(eventsFile, command string) error {
	f, err := os.OpenFile(eventsFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.WriteString(command)
	return err
}

func (e *traceFSEvent) Close() error {
	e.once.Do(func() {
		e.err = writeTraceFSCommand(e.eventsFile, fmt.Sprintf("-:%s/%s", e.group, e.name))
	})
	return e.err
}

type traceFSEventGroup struct {
	eventsFile string
	name       string
	once       sync.Once
	err        error
}

func (g *traceFSEventGroup) Close() error {
	// Kernels without group deletion reject an empty event name; the caller
	// then removes individual events.
	g.once.Do(func() {
		g.err = writeTraceFSCommand(g.eventsFile, fmt.Sprintf("-:%s/", g.name))
	})
	return g.err
}

func openTraceFSPerfEvent(eventID uint64, pid uint32) (int, error) {
	attr := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_TRACEPOINT,
		Config:      eventID,
		Sample_type: unix.PERF_SAMPLE_RAW,
		Sample:      1,
		Wakeup:      1,
	}
	targetPID := -1
	cpu := 0
	if pid != 0 {
		targetPID = int(pid)
		cpu = -1
	}

	return unix.PerfEventOpen(&attr, targetPID, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
}

type traceFSLink struct {
	fd      int
	linkFD  int // -1 without a BPF link
	event   *traceFSEvent
	fdOnce  sync.Once
	fdError error
}

func (l *traceFSLink) closePerfEvent() error {
	l.fdOnce.Do(func() {
		if l.linkFD >= 0 {
			l.fdError = unix.Close(l.linkFD)
		}
		l.fdError = errors.Join(l.fdError, unix.Close(l.fd))
	})
	return l.fdError
}

func (l *traceFSLink) Close() error {
	return errors.Join(l.closePerfEvent(), l.event.Close())
}

type traceFSLinks struct {
	links []*traceFSLink
	group *traceFSEventGroup
	once  sync.Once
	err   error
}

func (l *traceFSLinks) Close() error {
	l.once.Do(func() {
		errs := make([]error, len(l.links))
		var wg sync.WaitGroup
		for i, link := range l.links {
			wg.Go(func() { errs[i] = link.closePerfEvent() })
		}
		wg.Wait()

		groupErr := l.group.Close()
		if groupErr == nil {
			l.err = errors.Join(errs...)
			return
		}

		eventErrs := make([]error, len(l.links))
		for i, link := range l.links {
			wg.Go(func() { eventErrs[i] = link.event.Close() })
		}
		wg.Wait()
		if eventErr := errors.Join(eventErrs...); eventErr != nil {
			l.err = errors.Join(errors.Join(errs...), groupErr, eventErr)
			return
		}
		l.err = errors.Join(errs...)
	})
	return l.err
}
