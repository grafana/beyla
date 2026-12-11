// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover // import "go.opentelemetry.io/obi/pkg/appolly/discover"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/logger"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/watcher"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

const (
	defaultPollInterval = 5 * time.Second
	emptyDuration       = time.Duration(0)
	// procStatBufSize safely fits /proc/<pid>/stat for our parsing path.
	procStatBufSize = 4096
)

// procStatBufPool amortizes stat buffer allocations across all procStatReader callers.
var procStatBufPool = sync.Pool{
	New: func() any {
		return new([procStatBufSize]byte)
	},
}

type WatchEventType int

const (
	EventCreated = WatchEventType(iota)
	EventDeleted
	EventInstanceDeleted
	// EventExecutableReplaced retires instrumentation while retaining the process's selection.
	EventExecutableReplaced
	EventUpdated
)

type Event[T any] struct {
	Type WatchEventType
	Obj  T
}

type ProcessAttrs struct {
	pid            app.PID
	startTime      uint64 // Clock ticks since boot; unchanged by exec.
	executable     cacheKey
	openPorts      []uint32
	metadata       map[string]string
	podLabels      map[string]string
	podAnnotations map[string]string
	processAge     time.Duration
	detectedType   svc.InstrumentableType
	cmdArgs        string
}

func wplog() *slog.Logger {
	return slog.With("component", "discover.ProcessWatcher")
}

// ProcessWatcherRescan connects the process watcher to selector and criteria changes.
// Nil channels are ignored.
type ProcessWatcherRescan struct {
	// AddedPIDs re-emits the given PIDs on the next poll while retaining executable identity
	// (e.g. after an explicit AddPID of an already-seen process).
	AddedPIDs <-chan []app.PID
	// TargetsChanged requests re-evaluation of all running processes while preserving
	// executable identity and exit detection (e.g. after AddK8sWorkload).
	TargetsChanged <-chan struct{}
}

func (r ProcessWatcherRescan) enabled() bool {
	return r.AddedPIDs != nil || r.TargetsChanged != nil
}

// ProcessWatcherFunc polls every PollInterval for new processes and forwards either new or deleted process PIDs
// as well as PIDs from processes that setup a new connection.
// When rescan is enabled, the watcher re-emits processes for matching after selector or criteria changes.
func ProcessWatcherFunc(
	cfg *obi.Config,
	ebpfContext *ebpfcommon.EBPFEventContext,
	output *msg.Queue[[]Event[ProcessAttrs]],
	findingCriteria []services.Selector,
	rescan ProcessWatcherRescan,
) swarm.RunFunc {
	return ProcessWatcherWithCriteriaUpdates(cfg, ebpfContext, output, findingCriteria, rescan, nil)
}

// ProcessWatcherWithCriteriaUpdates also responds to static criteria refreshes.
func ProcessWatcherWithCriteriaUpdates(
	cfg *obi.Config,
	ebpfContext *ebpfcommon.EBPFEventContext,
	output *msg.Queue[[]Event[ProcessAttrs]],
	findingCriteria []services.Selector,
	rescan ProcessWatcherRescan,
	updates *services.CriteriaUpdates,
) swarm.RunFunc {
	acc := pollAccounter{
		cfg:               cfg,
		output:            output,
		interval:          cfg.Discovery.PollInterval,
		pids:              map[app.PID]ProcessAttrs{},
		pidPorts:          map[pidPort]ProcessAttrs{},
		listProcesses:     fetchProcessInfo,
		executableReady:   ExecutableReady,
		loadBPFWatcher:    loadBPFWatcher,
		loadBPFLogger:     loadBPFLogger,
		fetchPorts:        true,  // request a port scan once the BPF watcher becomes ready
		bpfWatcherEnabled: false, // async set by listening on the bpfWatchEvents channel
		stateMux:          sync.Mutex{},
		findingCriteria:   findingCriteria,
		logCriteria:       LogEnricherFindingCriteria(cfg),
		ebpfContext:       ebpfContext,
		rescan:            rescan,
		criteriaUpdates:   updates,
	}
	if acc.interval == 0 {
		acc.interval = defaultPollInterval
	}
	return acc.run
}

// pidPort associates a PID with its open port
type pidPort struct {
	Pid  app.PID
	Port uint32
}

// TODO: combine the poller with an eBPF listener (poll at start and e.g. every 30 seconds, and keep listening eBPF in background)
// ^ This is partially done, although it's not fully async, we only use the info to reduce the overhead of port scanning.
type pollAccounter struct {
	cfg      *obi.Config
	interval time.Duration
	// last polled process:ports accessible by its pid
	pids map[app.PID]ProcessAttrs
	// PIDs whose creation notification must be repeated without losing lifecycle history.
	rescanPIDs map[app.PID]struct{}
	// last polled process:ports accessible by a combination of pid/connection port
	// same process might appear several times
	pidPorts map[pidPort]ProcessAttrs
	// injectable function
	listProcesses func(bool) (map[app.PID]ProcessAttrs, error)
	// injectable function
	executableReady func(app.PID) (string, bool)
	// injectable function to load the bpf program
	loadBPFWatcher func(ctx context.Context, ebpfContext *ebpfcommon.EBPFEventContext, cfg *obi.Config, events chan<- watcher.Event) error
	loadBPFLogger  func(ctx context.Context, ebpfContext *ebpfcommon.EBPFEventContext, cfg *obi.Config) error
	// stateMux protects the pending poll requests and selector port ranges.
	stateMux          sync.Mutex
	bpfWatcherEnabled bool
	fetchPorts        bool
	forceRescan       bool
	portsOfInterest   services.IntEnum
	findingCriteria   []services.Selector
	logCriteria       []services.Selector
	criteriaUpdates   *services.CriteriaUpdates
	output            *msg.Queue[[]Event[ProcessAttrs]]
	ebpfContext       *ebpfcommon.EBPFEventContext
	rescan            ProcessWatcherRescan
	// pidsMu protects pids, pidPorts, and rescanPIDs across rescans and snapshots.
	pidsMu sync.Mutex
}

func (pa *pollAccounter) run(ctx context.Context) {
	defer pa.output.Close()

	pa.refreshPortCriteria()
	log := slog.With("component", "discover.ProcessWatcher", "interval", pa.interval)

	bpfWatchEvents := make(chan watcher.Event, 100)
	if err := pa.loadBPFWatcher(ctx, pa.ebpfContext, pa.cfg, bpfWatchEvents); err != nil {
		log.Error("Unable to load eBPF watcher for process events", "error", err)
		// will stop pipeline in cascade
		return
	}

	if pa.cfg.EBPF.BpfDebug {
		if err := pa.loadBPFLogger(ctx, pa.ebpfContext, pa.cfg); err != nil {
			log.Error("Unable to load eBPF logger for process events", "error", err)
			// keep running without logs
		}
	}

	go pa.watchForProcessEvents(ctx, log, bpfWatchEvents)

	if pa.rescan.enabled() {
		go pa.runRescanNotify(ctx, log)
	}

	for {
		fetchPorts, forceRescan := pa.pollRequirements()
		procs, err := pa.listProcesses(fetchPorts)
		if err != nil {
			if forceRescan {
				pa.rescanProcesses()
			}
			log.Warn("can't get system processes", "error", err)
		} else {
			if events := pa.snapshot(procs, forceRescan); len(events) > 0 {
				log.Debug("new process watching events", "len", len(events))
				pa.output.Send(events)
			}
		}
		select {
		case <-ctx.Done():
			log.Debug("context canceled. Exiting")
			return
		case <-time.After(pa.interval):
			// poll again
		}
	}
}

// runRescanNotify handles requests to re-emit processes on the next poll.
// Nil channels are inert in the select.
func (pa *pollAccounter) runRescanNotify(ctx context.Context, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case pids, ok := <-pa.rescan.AddedPIDs:
			if !ok {
				return
			}
			pa.forgetPIDs(pids)
			log.Debug("rescanning selected PIDs", "pids", pids)
		case _, ok := <-pa.rescan.TargetsChanged:
			if !ok {
				return
			}
			if pa.criteriaUpdates != nil {
				pa.rescanProcesses()
			} else {
				pa.forgetAll()
			}
			log.Debug("rescanning processes after selection targets changed")
		}
	}
}

// forgetPIDs resets creation notifications while preserving executable identity and exit detection.
func (pa *pollAccounter) forgetPIDs(pids []app.PID) {
	pa.pidsMu.Lock()
	defer pa.pidsMu.Unlock()
	if pa.rescanPIDs == nil {
		pa.rescanPIDs = make(map[app.PID]struct{}, len(pids))
	}
	for _, pid := range pids {
		pa.rescanPIDs[pid] = struct{}{}
	}
}

// forgetAll resets creation notifications for every tracked process without losing lifecycle history.
func (pa *pollAccounter) forgetAll() {
	pa.pidsMu.Lock()
	defer pa.pidsMu.Unlock()
	pa.rescanPIDs = make(map[app.PID]struct{}, len(pa.pids))
	for pid := range pa.pids {
		pa.rescanPIDs[pid] = struct{}{}
	}
}

func (pa *pollAccounter) bpfWatcherIsReady() {
	pa.stateMux.Lock()
	defer pa.stateMux.Unlock()
	pa.bpfWatcherEnabled = true
}

func (pa *pollAccounter) refetchPorts() {
	pa.stateMux.Lock()
	defer pa.stateMux.Unlock()
	pa.fetchPorts = true
}

// Consume both decisions before listing processes so a later rescan request
// cannot be applied to results collected without ports.
func (pa *pollAccounter) pollRequirements() (fetchPorts, forceRescan bool) {
	pa.stateMux.Lock()
	defer pa.stateMux.Unlock()

	if pa.criteriaUpdates != nil {
		select {
		case <-pa.criteriaUpdates.Changed():
			pa.forceRescan = true
		default:
		}

		if pa.forceRescan {
			pa.refreshPortCriteria()
		}
	}

	forceRescan = pa.forceRescan
	pa.forceRescan = false
	fetchPorts = pa.portsOfInterest.Len() > 0 && (!pa.bpfWatcherEnabled || pa.fetchPorts || forceRescan)
	if pa.bpfWatcherEnabled {
		pa.fetchPorts = false
	}

	return fetchPorts, forceRescan
}

func (pa *pollAccounter) refreshPortCriteria() {
	var ports services.IntEnum
	var include, exclude []services.Selector

	if pa.criteriaUpdates != nil {
		include, exclude = pa.criteriaUpdates.Current()
	} else {
		include, exclude = pa.findingCriteria, ExcludingCriteria(pa.cfg)
		// Callers can supply finding criteria separately from the legacy top-level port.
		ports.Ranges = append(ports.Ranges, pa.cfg.Port.Ranges...)
	}

	for _, criteria := range [][]services.Selector{include, exclude, pa.logCriteria} {
		for _, selector := range criteria {
			ports.Ranges = append(ports.Ranges, selector.GetOpenPorts().Ranges...)
		}
	}

	pa.portsOfInterest = ports
}

func (pa *pollAccounter) portOpened(port int) {
	pa.stateMux.Lock()
	defer pa.stateMux.Unlock()

	if pa.portsOfInterest.Matches(port) {
		pa.fetchPorts = true
	}
}

func (pa *pollAccounter) watchForProcessEvents(ctx context.Context, log *slog.Logger, events <-chan watcher.Event) {
	swarms.ForEachInput(ctx, events, log.Debug, func(e watcher.Event) {
		switch e.Type {
		case watcher.Ready:
			pa.bpfWatcherIsReady()
		case watcher.NewPort:
			pa.portOpened(int(e.Payload))
		default:
			log.Warn("Unknown ebpf process watch event", "type", e.Type)
		}
	})
}

func (pa *pollAccounter) processTooNew(proc ProcessAttrs) bool {
	_, existingProcess := pa.pids[proc.pid]
	if existingProcess {
		return false
	}
	// Port scans leave processAge at zero so a newly opened port can trigger discovery immediately.
	return proc.processAge != time.Duration(0) && (proc.processAge < pa.cfg.Discovery.MinProcessAge)
}

// snapshot compares the current processes with the status of the previous poll
// and forwards a list of process creation/deletion events
func (pa *pollAccounter) snapshot(fetchedProcs map[app.PID]ProcessAttrs, forceRescan bool) []Event[ProcessAttrs] {
	pa.pidsMu.Lock()
	defer pa.pidsMu.Unlock()
	log := wplog()
	var events []Event[ProcessAttrs]
	currentPidPorts := make(map[pidPort]ProcessAttrs, len(fetchedProcs))
	currentProcs := maps.Clone(fetchedProcs)
	reportedProcs := map[app.PID]struct{}{}
	notReadyProcs := map[app.PID]struct{}{}
	// notify processes that are new, or already existed but have a new connection
	for pid, proc := range currentProcs {
		_, rescan := pa.rescanPIDs[pid]
		rescan = rescan || forceRescan
		if previous, ok := pa.pids[pid]; ok {
			sameProcess := previous.startTime != 0 && previous.startTime == proc.startTime
			pidReused := previous.startTime != 0 && proc.startTime != 0 && previous.startTime != proc.startTime
			if proc.startTime == 0 {
				proc.startTime = previous.startTime
				currentProcs[pid] = proc
			}
			if pidReused || (proc.executable.Ino != 0 && previous.executable != proc.executable) {
				eventType := EventDeleted
				if sameProcess {
					eventType = EventExecutableReplaced
				}
				events = append(events, Event[ProcessAttrs]{Type: eventType, Obj: previous})
				delete(pa.pids, pid)
				// Exec can inherit listening sockets without a new-port event.
				pa.refetchPorts()
			} else if proc.executable.Ino == 0 {
				// Preserve the last identity when procfs is temporarily unreadable.
				proc.executable = previous.executable
				currentProcs[pid] = proc
			}
		}
		// if the process does not have open ports, we might still notify it
		// for example, if it's a client with ephemeral connections, which might be later matched by executable name
		if len(proc.openPorts) == 0 {
			if pa.checkNewProcessNotification(pid, reportedProcs, notReadyProcs, rescan) {
				if pa.processTooNew(proc) {
					log.Debug("delaying process analysis, too soon", "pid", pid, "age", proc.processAge)
					notReadyProcs[pid] = struct{}{}
					continue
				}
				events = append(events, Event[ProcessAttrs]{Type: EventCreated, Obj: proc})
				log.Debug("process added", "pid", pid)
			}
		} else {
			for _, port := range proc.openPorts {
				if pa.checkNewProcessConnectionNotification(proc, port, currentPidPorts, reportedProcs, notReadyProcs, rescan) {
					events = append(events, Event[ProcessAttrs]{Type: EventCreated, Obj: proc})
					log.Debug("process added", "pid", pid, "port", port)
					// skip checking new connections for that process
					continue
				}
			}
		}
	}

	// notify processes that are removed
	for pid, proc := range pa.pids {
		if _, ok := fetchedProcs[pid]; !ok {
			events = append(events, Event[ProcessAttrs]{Type: EventDeleted, Obj: proc})
			log.Debug("process removed", "pid", pid)
		}
	}

	// Remove the processes that are not fully instantiated from the list before
	// caching the current pids in the snapshot.
	for pid := range notReadyProcs {
		delete(currentProcs, pid)
	}

	for pp := range currentPidPorts {
		if _, ok := notReadyProcs[pp.Pid]; ok {
			delete(currentPidPorts, pp)
		}
	}

	pa.pids = currentProcs
	pa.pidPorts = currentPidPorts
	clear(pa.rescanPIDs)
	return events
}

func ExecutableReady(pid app.PID) (string, bool) {
	proc, err := process.NewProcess(int32(pid))
	if err != nil {
		return "", false
	}
	exePath, err := proc.Exe()
	if err != nil {
		return exePath, errors.Is(err, os.ErrNotExist)
	}

	return exePath, (exePath != "/" && exePath != "")
}

func (pa *pollAccounter) checkNewProcessConnectionNotification(
	proc ProcessAttrs,
	port uint32,
	currentPidPorts map[pidPort]ProcessAttrs,
	reportedProcs, notReadyProcs map[app.PID]struct{},
	forceRescan bool,
) bool {
	pp := pidPort{Pid: proc.pid, Port: port}
	currentPidPorts[pp] = proc
	// the connection existed before iff we already had registered this pid/port pair
	_, existingConnection := pa.pidPorts[pp]
	// the proc existed before iff we already had registered this pid
	_, existingProcess := pa.pids[proc.pid]
	// we notify the creation either if the connection and the process is new...
	if forceRescan || !existingConnection || !existingProcess {
		// ...also if we haven't already reported the process in the last "snapshot" invocation
		if _, ok := reportedProcs[pp.Pid]; !ok {
			// avoid notifying multiple times the same process if it has multiple connections
			reportedProcs[proc.pid] = struct{}{}
			exec, ok := pa.executableReady(pp.Pid)
			if ok {
				wplog().Debug("Executable ready", "path", exec, "pid", pp.Pid, "port", port)
				return true
			}
			notReadyProcs[pp.Pid] = struct{}{}
			wplog().Debug("Executable not ready", "path", exec, "pid", pp.Pid, "port", port)
		}
	}
	return false
}

// checkNewProcessNotification returns true if the process has to be notified as new.
// It accordingly updates the reportedProcs map
func (pa *pollAccounter) checkNewProcessNotification(pid app.PID, reportedProcs, notReadyProcs map[app.PID]struct{}, forceRescan bool) bool {
	// the proc existed before iff we already had registered this pid from a previous snapshot
	if _, existingProcess := pa.pids[pid]; forceRescan || !existingProcess {
		// ...also if we haven't already reported the process in the last "snapshot" invocation
		if _, ok := reportedProcs[pid]; !ok {
			// avoid notifying multiple times the same process if it has multiple connections
			reportedProcs[pid] = struct{}{}
			exec, ok := pa.executableReady(pid)
			if ok {
				wplog().Debug("Executable ready", "path", exec, "pid", pid)
				return true
			}
			notReadyProcs[pid] = struct{}{}
			wplog().Debug("Executable not ready", "path", exec, "pid", pid)
		}
	}
	return false
}

func ProcessAgeFunc() func(app.PID) time.Duration {
	r := procStatReader{}
	return r.processAge
}

// overridden in tests
var processAgeFunc = ProcessAgeFunc()

// see https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html
func parseProcStatField(buf string, field int) string {
	inParens := false

	// field 2 is the comm, which is deliminated by parens and can contain
	// whitespace, e.g. (foo bar) - this function accounts for that
	f := func(c rune) bool {
		if c == '(' {
			inParens = true
			return true
		}

		if inParens {
			if c == ')' {
				inParens = false
				return true
			}

			return false
		}

		return c == ' '
	}

	i := 1

	for word := range strings.FieldsFuncSeq(buf, f) {
		if i == field {
			return word
		}

		i++
	}

	return ""
}

type procStatReader struct{}

func (r *procStatReader) getProcStatField(pid app.PID, field int) string {
	bufPtr, ok := procStatBufPool.Get().(*[procStatBufSize]byte)
	if !ok {
		bufPtr = new([procStatBufSize]byte)
	}
	defer procStatBufPool.Put(bufPtr)

	path := fmt.Sprintf("/proc/%d/stat", pid)

	f, err := os.Open(path)
	if err != nil {
		return ""
	}

	defer f.Close()

	nbytes, err := f.Read(bufPtr[:])
	if err != nil {
		return ""
	}

	return parseProcStatField(string(bufPtr[:nbytes]), field)
}

func ticksToNanosecond(ticks uint64) uint64 {
	clkTck := 100 // default for Linux

	return ticks * 1e9 / uint64(clkTck)
}

func nsToDuration(ns uint64) time.Duration {
	if ns > math.MaxInt64 {
		return time.Duration(math.MaxInt64) // clamp
	}

	return time.Duration(ns)
}

func (r *procStatReader) getProcStartTime(pid app.PID) uint64 {
	const startTimePos = 22

	val := r.getProcStatField(pid, startTimePos)

	if val == "" {
		return 0
	}

	startTimeTicks, err := strconv.ParseUint(val, 10, 64)
	if err != nil {
		return 0
	}

	return ticksToNanosecond(startTimeTicks)
}

func (r *procStatReader) processAge(pid app.PID) time.Duration {
	procStartTime := r.getProcStartTime(pid)

	if procStartTime == 0 {
		return emptyDuration
	}

	now := currentTime()

	if now < procStartTime {
		return emptyDuration
	}

	return nsToDuration(now - procStartTime)
}

// overridden in tests
var processPidsFunc = process.Pids

// fetchProcessInfo returns a map with the PIDs of all the running processes as a key,
// and the open ports for the given process as a value
func fetchProcessInfo(scanPorts bool) (map[app.PID]ProcessAttrs, error) {
	log := wplog()
	processes := map[app.PID]ProcessAttrs{}
	pids, err := processPidsFunc()
	if err != nil {
		return nil, fmt.Errorf("can't get processes: %w", err)
	}

	for _, pid := range pids {
		startTime, _ := procs.StartTime(app.PID(pid))
		dev, ino, _ := FindINodeForPID(app.PID(pid))
		executable := cacheKey{Dev: dev, Ino: ino}
		if !scanPorts {
			processes[app.PID(pid)] = ProcessAttrs{pid: app.PID(pid), startTime: startTime, executable: executable, detectedType: svc.InstrumentableUnknown, openPorts: []uint32{}, processAge: processAgeFunc(app.PID(pid))}
			continue
		}
		openPorts, err := processPorts(context.Background(), app.PID(pid))
		if err != nil {
			log.Debug("can't get connections for process. Skipping", "pid", pid, "error", err)
			continue
		}
		processes[app.PID(pid)] = ProcessAttrs{pid: app.PID(pid), startTime: startTime, executable: executable, detectedType: svc.InstrumentableUnknown, openPorts: openPorts, processAge: time.Duration(0)}
	}
	return processes, nil
}

// Replaceable for tests with synthetic processes.
var processPorts = func(ctx context.Context, pid app.PID) ([]uint32, error) {
	conns, err := net.ConnectionsPidWithContext(ctx, "inet", int32(pid))
	if err != nil {
		return nil, err
	}
	var ports []uint32
	// TODO: Cap the size of this array, leaking client ephemeral ports will cause this to grow very long.
	for _, conn := range conns {
		ports = append(ports, conn.Laddr.Port)
	}
	return ports, nil
}

func loadBPFWatcher(ctx context.Context, ebpfEventContext *ebpfcommon.EBPFEventContext, cfg *obi.Config, events chan<- watcher.Event) error {
	wt := watcher.New(cfg, events)
	return ebpf.RunUtilityTracer(ctx, ebpfEventContext, wt, cfg)
}

func loadBPFLogger(ctx context.Context, ebpfEventContext *ebpfcommon.EBPFEventContext, cfg *obi.Config) error {
	wt := logger.New(cfg)
	return ebpf.RunUtilityTracer(ctx, ebpfEventContext, wt, cfg)
}

// rescanProcesses re-emits live processes while preserving exit detection across a refresh.
func (pa *pollAccounter) rescanProcesses() {
	pa.stateMux.Lock()
	defer pa.stateMux.Unlock()
	pa.forceRescan = true
}
