// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package k8s // import "go.opentelemetry.io/obi/pkg/internal/pipe/transform/k8s"

import (
	"errors"
	"log/slog"
	"time"

	"github.com/containers/common/pkg/cgroupv2"
	"github.com/hashicorp/golang-lru/v2/expirable"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	ikube "go.opentelemetry.io/obi/pkg/internal/kube"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/kube"
)

const (
	processCacheLen = 4096
	// bounds how long a reused pid keeps the container of the process that had it before
	processCacheTTL = time.Minute
	// USER_HZ, the unit of the start time in /proc/<pid>/stat
	clockTicksPerSecond = 100
)

// overridden in tests
var bootOffset = procs.BootOffset

// processPods finds the pod of the process that owns a socket. It labels hostNetwork pods,
// whose IP is their Node's.
type processPods struct {
	log        *slog.Logger
	store      *kube.Store
	infoForPID func(app.PID) (container.Info, error)
	startTime  func(app.PID) (uint64, error)
	// on cgroup v1 and hybrid hosts processes of different containers can share a cgroup id
	byCgroup bool
	// false when the recorded pids may be host pids that /proc numbers as other processes
	pidNamespaceKnown bool
	// keyed by the cgroup id where it names a container (pure cgroup v2), else by the pid
	containerIDs *expirable.LRU[uint64, processContainer]
}

type processContainer struct {
	// "" when the process is not in a container
	id string
	// start time of the process the entry was read from, which a pid key needs to tell it from
	// a process that reused the pid
	startTicks uint64
}

func newProcessPods(store *kube.Store) *processPods {
	byCgroup, _ := cgroupv2.Enabled()
	pidNamespaceKnown := ebpfcommon.PIDNamespaceKnown()
	if !pidNamespaceKnown {
		log().Info("can't read the pid namespace of /proc: hostNetwork pods keep the labels of their Node")
	}
	return &processPods{
		log:               log(),
		store:             store,
		infoForPID:        container.InfoForPID,
		startTime:         procs.StartTime,
		byCgroup:          byCgroup,
		pidNamespaceKnown: pidNamespaceKnown,
		containerIDs:      newContainerIDCache(byCgroup),
	}
}

func newContainerIDCache(byCgroup bool) *expirable.LRU[uint64, processContainer] {
	return expirable.NewLRU[uint64, processContainer](processCacheLen, nil, containerIDCacheTTL(byCgroup))
}

// A cgroup id is never reused while the host runs, so the container it names never changes.
func containerIDCacheTTL(byCgroup bool) time.Duration {
	if byCgroup {
		return 0
	}
	return processCacheTTL
}

// socketStartNs is when the tracer recorded pid: a process that started after it only reused the pid.
// The second value is the name of the process's container.
func (p *processPods) pod(cgroupID uint64, pid uint32, socketStartNs uint64) (*ikube.CachedObjMeta, string) {
	if !p.pidNamespaceKnown {
		return nil, ""
	}

	key := uint64(pid)
	if p.byCgroup {
		key = cgroupID
	}

	cached, ok := p.containerIDs.Get(key)
	if ok && !p.byCgroup && !p.stillOwnsPID(pid, cached.startTicks) {
		p.containerIDs.Remove(key)
		ok = false
	}
	if !ok {
		cached, ok = p.lookupContainer(pid, socketStartNs)
		if !ok {
			return nil, ""
		}
		p.containerIDs.Add(key, cached)
	}
	// a pid key's entry can come from a process that took the pid after this socket's process
	if !p.byCgroup && !startedBefore(cached.startTicks, socketStartNs) {
		return nil, ""
	}
	if cached.id == "" {
		return nil, ""
	}

	// not cached: the pod can reach the store after its first socket
	return p.store.PodContainerByContainerID(cached.id)
}

// lookupContainer returns false when the answer can't be cached: the process is gone or
// reused its pid, but another process in its cgroup may still answer.
func (p *processPods) lookupContainer(pid uint32, socketStartNs uint64) (processContainer, bool) {
	if pid == 0 {
		return processContainer{}, false
	}

	info, err := p.infoForPID(app.PID(pid))
	notInContainer := errors.Is(err, container.ErrContainerNotFound)
	if err != nil && !notInContainer {
		p.log.Debug("can't find the container of the socket's process", "pid", pid, "error", err)
		return processContainer{}, false
	}
	// after the cgroup read: a process that took the pid in between shows up as too late
	ticks, err := p.startTime(app.PID(pid))
	if err != nil || !startedBefore(ticks, socketStartNs) {
		return processContainer{}, false
	}

	if notInContainer {
		return processContainer{startTicks: ticks}, true
	}
	return processContainer{id: info.ContainerID, startTicks: ticks}, true
}

func (p *processPods) stillOwnsPID(pid uint32, startTicks uint64) bool {
	ticks, err := p.startTime(app.PID(pid))
	return err == nil && ticks == startTicks
}

// The start time counts time the host spent suspended and socketStartNs doesn't, so the offset
// between the two clocks is added. A suspend after the socket's first send or receive makes
// the socket look later than it is.
func startedBefore(startTicks, socketStartNs uint64) bool {
	return startTicks*uint64(time.Second/clockTicksPerSecond) <= socketStartNs+uint64(bootOffset())
}
