// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stats // import "go.opentelemetry.io/obi/pkg/internal/statsolly/stats"

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	ciliumebpf "github.com/cilium/ebpf"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// tcpIoSweepInterval bounds how late the bytes of an idle socket are exported.
const tcpIoSweepInterval = 10 * time.Second

// tcpIoReadBatchLen is the number of tcp_io_accum entries read per batch syscall.
const tcpIoReadBatchLen = 1024

// tcpIoMissedSweepsBeforeDrop keeps a socket that left the map for 50 to 60 s, much longer than
// the ring buffer takes to deliver its close event (pkg/ebpf/common flushes it every 3 s).
// Dropping it earlier would make a late close event export the whole total again.
const tcpIoMissedSweepsBeforeDrop = 6

var errTCPIoBatchNoProgress = errors.New("batch lookup returned no entries and no error")

func swlog() *slog.Logger {
	return slog.With("component", "stat.TCPIoSweeper")
}

// tcpIoKey identifies one direction of one socket. The kernel keys tcp_io_accum by the socket
// address, which a new socket can reuse; the creation time tells the two apart.
type tcpIoKey struct {
	sockPtr   uint64
	startNs   uint64
	direction uint8
}

type tcpIoEntry struct {
	sockPtr uint64
	accum   ebpf.TCPIoAccum
}

// tcpIoSnapshot is one read of tcp_io_accum.
type tcpIoSnapshot struct {
	entries []tcpIoEntry
	// set when the read stopped early: the sockets it did not reach may still be in the map
	partial bool
}

type tcpIoExported struct {
	total uint64
	// consecutive sweeps that did not find the socket in the map
	missed uint8
}

// TCPIoTotals keeps the running total exported last for each socket and direction, so the
// sweeper and the close events export every byte once.
type TCPIoTotals struct {
	mu       sync.Mutex
	exported map[tcpIoKey]tcpIoExported

	// A sweep reads the map without the lock. A socket that closes meanwhile is recorded here:
	// the read may hold an older total for it, which its close event already covered.
	reading            bool
	closedWhileReading map[tcpIoKey]struct{}
}

func NewTCPIoTotals() *TCPIoTotals {
	return &TCPIoTotals{
		exported:           map[tcpIoKey]tcpIoExported{},
		closedWhileReading: map[tcpIoKey]struct{}{},
	}
}

// closeDelta returns the bytes of a closed socket that no sweep exported yet, and forgets it.
func (t *TCPIoTotals) closeDelta(key tcpIoKey, total uint64) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()

	last := t.exported[key].total
	delete(t.exported, key)
	if t.reading {
		t.closedWhileReading[key] = struct{}{}
	}
	// only the flush probes delete, and no send can follow their copy; the check keeps a bad event
	// from wrapping the subtraction
	if total <= last {
		return 0
	}
	return total - last
}

// sweep reads every socket's running totals and returns a stat for each direction that grew.
// The read takes many syscalls and runs without the lock, so close events are parsed meanwhile.
// Only one sweep may run at a time.
func (t *TCPIoTotals) sweep(read func() (tcpIoSnapshot, error)) ([]*ebpf.Stat, error) {
	t.beginRead()
	snapshot, err := read()

	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.endRead()

	if err != nil {
		return nil, err
	}

	current := make(map[tcpIoKey]tcpIoExported, len(t.exported))
	var stats []*ebpf.Stat
	for i := range snapshot.entries {
		entry := &snapshot.entries[i]
		stats = t.sweepDirection(current, stats, entry, uint8(ebpf.CodeDirectionTransmit), entry.accum.TransmitBytes)
		stats = t.sweepDirection(current, stats, entry, uint8(ebpf.CodeDirectionReceive), entry.accum.ReceiveBytes)
	}

	// a socket missing from the map was closed, with its event maybe still in the ring buffer,
	// or evicted
	for key, last := range t.exported {
		if _, found := current[key]; found {
			continue
		}
		// A partial read says nothing about the sockets it did not reach, so it ages none. A read
		// is partial only when the map changes under the iterator: the complete ones age the
		// sockets that are gone.
		if !snapshot.partial {
			last.missed++
		}
		if last.missed >= tcpIoMissedSweepsBeforeDrop {
			continue
		}
		current[key] = last
	}
	t.exported = current
	return stats, nil
}

func (t *TCPIoTotals) beginRead() {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.reading = true
}

func (t *TCPIoTotals) endRead() {
	t.reading = false
	clear(t.closedWhileReading)
}

func (t *TCPIoTotals) sweepDirection(
	current map[tcpIoKey]tcpIoExported, stats []*ebpf.Stat, entry *tcpIoEntry, direction uint8, total uint64,
) []*ebpf.Stat {
	if total == 0 {
		return stats
	}
	key := tcpIoKey{sockPtr: entry.sockPtr, startNs: entry.accum.StartNs, direction: direction}
	if _, closed := t.closedWhileReading[key]; closed {
		return stats
	}
	// Iterate restarts from the first key when the current one is deleted, so it can return a key twice
	last, seen := current[key]
	if !seen {
		last = t.exported[key]
	}
	current[key] = tcpIoExported{total: max(total, last.total)}
	if total <= last.total {
		return stats
	}
	return append(stats, &ebpf.Stat{
		Type: ebpf.StatTypeTCPIo,
		TCPIo: &ebpf.TCPIo{
			Direction: direction,
			Role:      entry.accum.Role,
			Bytes:     total - last.total,
		},
		CommonAttrs: tcpIoCommonAttrs(entry.accum.Conn, entry.accum.CgroupID, entry.accum.PID, entry.accum.StartNs),
	})
}

// tcpIoMapReader reads tcp_io_accum without deleting from it: only the kernel flush probes
// do, so no probe can write into an entry that userspace just freed.
type tcpIoMapReader struct {
	accum *ciliumebpf.Map

	// set when the kernel lacks batch lookup on this map type
	iterate bool
	// a batch lookup that keeps failing would otherwise warn every sweep
	batchErrorLogged bool

	keys    []uint64
	values  []ebpf.TCPIoAccum
	entries []tcpIoEntry
}

func newTCPIoMapReader(accum *ciliumebpf.Map) *tcpIoMapReader {
	return &tcpIoMapReader{
		accum:  accum,
		keys:   make([]uint64, tcpIoReadBatchLen),
		values: make([]ebpf.TCPIoAccum, tcpIoReadBatchLen),
	}
}

// read stops with the context's error when ctx is done: a large map takes many calls, and the
// last sweep must not outlive the shutdown budget.
func (r *tcpIoMapReader) read(ctx context.Context) (tcpIoSnapshot, error) {
	r.entries = r.entries[:0]
	if r.iterate {
		return r.readIterate(ctx)
	}

	err := r.readBatches(ctx)
	if err == nil || ctx.Err() != nil {
		return tcpIoSnapshot{entries: r.entries}, err
	}

	// only a missing batch API is permanent: any other error can be gone at the next sweep
	r.iterate = errors.Is(err, ciliumebpf.ErrNotSupported)
	r.logBatchError(err)
	r.entries = r.entries[:0]
	return r.readIterate(ctx)
}

func (r *tcpIoMapReader) logBatchError(err error) {
	if r.iterate {
		swlog().Info("batch map lookup is not supported, falling back to map iteration", "error", err)
		return
	}
	if r.batchErrorLogged {
		swlog().Debug("batch map lookup failed, reading tcp_io_accum by iteration", "error", err)
		return
	}
	r.batchErrorLogged = true
	swlog().Warn("batch map lookup failed, reading tcp_io_accum by iteration for this sweep", "error", err)
}

func (r *tcpIoMapReader) readBatches(ctx context.Context) error {
	var cursor ciliumebpf.MapBatchCursor
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		n, err := r.accum.BatchLookup(&cursor, r.keys, r.values, nil)
		for i := range n {
			r.entries = append(r.entries, tcpIoEntry{sockPtr: r.keys[i], accum: r.values[i]})
		}
		if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		// the kernel copies at least one bucket per successful call: without this check a lookup
		// that breaks that rule would spin here forever
		if n == 0 {
			return errTCPIoBatchNoProgress
		}
	}
}

func (r *tcpIoMapReader) readIterate(ctx context.Context) (tcpIoSnapshot, error) {
	var (
		sockPtr uint64
		accum   ebpf.TCPIoAccum
	)
	iterator := r.accum.Iterate()
	for {
		if len(r.entries)%tcpIoReadBatchLen == 0 {
			if err := ctx.Err(); err != nil {
				return tcpIoSnapshot{}, err
			}
		}

		if !iterator.Next(&sockPtr, &accum) {
			break
		}
		r.entries = append(r.entries, tcpIoEntry{sockPtr: sockPtr, accum: accum})
	}

	err := iterator.Err()
	// sockets closing during the walk restart it, and the iterator gives up after too many
	// restarts: the entries it returned before that are valid
	if errors.Is(err, ciliumebpf.ErrIterationAborted) {
		swlog().Debug("iteration of tcp_io_accum aborted, exporting the entries read so far", "entries", len(r.entries))
		return tcpIoSnapshot{entries: r.entries, partial: true}, nil
	}
	if err != nil {
		return tcpIoSnapshot{}, err
	}
	return tcpIoSnapshot{entries: r.entries}, nil
}

// TCPIoSweeper periodically exports the bytes that sockets accumulated since the last sweep,
// so a connection that stays open still reports its traffic.
type TCPIoSweeper struct {
	totals          *TCPIoTotals
	reader          *tcpIoMapReader
	interval        time.Duration
	shutdownTimeout time.Duration
	probesDetached  <-chan struct{}

	readErrorLogged bool
}

// NewTCPIoSweeper returns nil when accum is nil, which is when the tcp io metric is disabled.
// probesDetached must be closed once the probes that write accum are detached: the last sweep
// waits for it, so it reads every byte they added.
func NewTCPIoSweeper(
	totals *TCPIoTotals, accum *ciliumebpf.Map, shutdownTimeout time.Duration, probesDetached <-chan struct{},
) *TCPIoSweeper {
	if accum == nil {
		return nil
	}
	return &TCPIoSweeper{
		totals:          totals,
		reader:          newTCPIoMapReader(accum),
		interval:        tcpIoSweepInterval,
		shutdownTimeout: shutdownTimeout,
		probesDetached:  probesDetached,
	}
}

// Loop marks out as closeable at once when the sweeper is nil, so a queue shared with the
// ring buffer tracer still closes.
func (s *TCPIoSweeper) Loop(out *msg.Queue[[]*ebpf.Stat]) swarm.RunFunc {
	return func(ctx context.Context) {
		defer out.MarkCloseable()
		if s == nil {
			return
		}

		// Both deadlines count from the shutdown signal, so a sweep whose send is blocked when the
		// signal arrives spends the same budget as the last sweep.
		drainTimeout := shutdown.DrainTimeout(s.shutdownTimeout)
		detachWait := s.detachWait(drainTimeout)
		detachCtx, cancelDetach := shutdown.DrainContext(ctx, detachWait)
		defer cancelDetach()

		// A sweep records its totals before sending them, so its batch can wait for the queue
		// until the last sweep has to be over.
		sendCtx, cancelSend := shutdown.DrainContext(ctx, detachWait+drainTimeout)
		defer cancelSend()

		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				s.lastSweep(detachCtx, sendCtx, out)
				return
			case <-ticker.C:
				s.sweepAndSend(sendCtx, out)
			}
		}
	}
}

// lastSweep waits until the probes stop adding: the shutdown signal detaches them, and the map
// stays readable because StatsFetcher.Close detaches the probes only. Each detach waits for an
// RCU grace period, which can take longer than a drain budget, so the wait has its own deadline.
func (s *TCPIoSweeper) lastSweep(detachCtx, sendCtx context.Context, out *msg.Queue[[]*ebpf.Stat]) {
	// no budget to read the map or to send
	if shutdown.DrainTimeout(s.shutdownTimeout) <= 0 {
		return
	}

	if !s.waitForDetach(detachCtx) {
		swlog().Warn("the probes are still attached: the last sweep of tcp_io_accum misses the bytes they add after it")
	}
	s.sweepAndSend(sendCtx, out)
}

func (s *TCPIoSweeper) waitForDetach(deadline context.Context) bool {
	select {
	case <-s.probesDetached:
		return true
	case <-deadline.Done():
	}

	// both are ready when a blocked send kept the sweeper past the deadline
	select {
	case <-s.probesDetached:
		return true
	default:
		return false
	}
}

// detachWait ends two drain budgets before the export budget does: one for the last sweep, one
// for the exporters, which make their final flush on the export budget once the sweep has sent.
func (s *TCPIoSweeper) detachWait(drainTimeout time.Duration) time.Duration {
	exportBudget := shutdown.ExportBudget(tracefs.EffectiveShutdownTimeout(s.shutdownTimeout))
	return exportBudget - 2*drainTimeout
}

func (s *TCPIoSweeper) sweepAndSend(ctx context.Context, out *msg.Queue[[]*ebpf.Stat]) {
	stats, err := s.totals.sweep(func() (tcpIoSnapshot, error) { return s.reader.read(ctx) })
	if err != nil {
		if ctx.Err() != nil {
			swlog().Debug("shutdown stopped the read of tcp_io_accum", "error", err)
			return
		}
		s.logReadError(err)
		return
	}
	if len(stats) > 0 {
		out.SendCtx(ctx, stats)
	}
}

// logReadError warns once: a read that keeps failing would otherwise log every sweep.
func (s *TCPIoSweeper) logReadError(err error) {
	if s.readErrorLogged {
		swlog().Debug("can't read tcp_io_accum", "error", err)
		return
	}
	s.readErrorLogged = true
	swlog().Warn("can't read tcp_io_accum: the bytes of open connections are exported only when they close",
		"error", err)
}
