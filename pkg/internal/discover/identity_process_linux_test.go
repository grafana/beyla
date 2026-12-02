package discover

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	ctxpb "go.opentelemetry.io/proto/otlp/processcontext/v1development"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"

	"github.com/grafana/beyla/v3/pkg/beyla"
	beylasvc "github.com/grafana/beyla/v3/pkg/services"
)

func TestIdentityDiscoveryDoesNotRescanUnchangedProcesses(t *testing.T) {
	for _, field := range []string{beylasvc.ServiceName, beylasvc.ServiceNamespace} {
		t.Run(field, func(t *testing.T) {
			glob := services.NewGlob("unmatched-service-identity")
			discoverTestIdentity(t, &services.GlobAttributes{Metadata: services.MetadataGlobMap{field: &glob}})
		})
	}
}

func TestIdentityDiscoveryMatchesPublishedSDKContext(t *testing.T) {
	// Some container profiles block process_vm_readv even for the calling process.
	_, err := unix.ProcessVMReadv(os.Getpid(), nil, nil, 0)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("reading SDK process context requires process_vm_readv: %v", err)
	}
	require.NoError(t, err)
	// Discovery reads the target's initial environment from /proc, where explicit names take precedence.
	if os.Getenv("OTEL_SERVICE_NAME") != "" || os.Getenv("OTEL_RESOURCE_ATTRIBUTES") != "" {
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
		child.Env = append(os.Environ(), "OTEL_SERVICE_NAME=", "OTEL_RESOURCE_ATTRIBUTES=")
		output, err := child.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	const name, namespace = "sdk-payment", "sdk-shop"
	publishSDKIdentity(t, name, namespace)
	rule := identityRule(name)
	ns := services.NewGlob(namespace)
	rule.Metadata[beylasvc.ServiceNamespace] = &ns
	id := discoverTestIdentity(t, rule)
	require.Equal(t, name, id.name)
	require.Equal(t, namespace, id.namespace)
	require.True(t, predicateFor(rule).matches(id))
}

func discoverTestIdentity(t *testing.T, rule services.Selector) processIdentity {
	t.Helper()
	var id processIdentity
	synctest.Test(t, func(t *testing.T) {
		cfg := beyla.DefaultConfig()
		cfg.Discovery.MinProcessAge = 0
		cfg.Discovery.PollInterval = 2 * time.Second
		cfg.Discovery.ProcessContextPollInterval = time.Second
		finder := ProcessFinder{cfg: cfg, ctxInfo: &global.ContextInfo{Metrics: imetrics.NoopReporter{}}}
		rules := ruleSet{include: []services.Selector{rule}}
		criteria := newIdentityCriteria(rules, nil, services.NewCriteriaUpdatesWithSampler(nil, nil, nil))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var nodes swarm.Instancer
		processes := msg.NewQueue[[]surveyMatch]()
		require.NoError(t, finder.connectServiceIdentity(ctx, &nodes, criteria, processes))
		pipeline, err := nodes.Instance(ctx)
		require.NoError(t, err)
		pipeline.Start(ctx)
		path, err := os.Executable()
		require.NoError(t, err)
		self := &services.ProcessInfo{Pid: app.PID(os.Getpid()), PPid: app.PID(os.Getppid()), ExePath: path}
		processes.Send([]surveyMatch{identityEvent(obiDiscover.EventCreated, self)})
		synctest.Wait()
		time.Sleep(cfg.Discovery.PollInterval) // Allow the initial criteria update to validate process lifetimes.
		synctest.Wait()

		// Language detection can read maps when the process is first discovered.
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
		_, err = unix.InotifyAddWatch(fd, "/proc/self/maps", unix.IN_OPEN)
		require.NoError(t, err)
		_, err = unix.InotifyAddWatch(fd, "/proc/self/stat", unix.IN_OPEN)
		require.NoError(t, err)
		// Discovery can emit events every poll while unrelated processes come and go.
		child := exec.CommandContext(t.Context(), "sleep", "60")
		require.NoError(t, child.Start())
		t.Cleanup(func() {
			_ = child.Process.Kill()
			_ = child.Wait()
		})
		other := &services.ProcessInfo{Pid: app.PID(child.Process.Pid), PPid: self.Pid, ExePath: child.Path}
		processes.Send([]surveyMatch{identityEvent(obiDiscover.EventCreated, other)})
		processes.Send([]surveyMatch{identityEvent(obiDiscover.EventDeleted, other)})
		time.Sleep(3 * cfg.Discovery.ProcessContextPollInterval)
		synctest.Wait()
		var event [unix.SizeofInotifyEvent]byte
		_, err = unix.Read(fd, event[:])
		require.ErrorIs(t, err, unix.EAGAIN, "idle discovery reopened a stable candidate's stat or maps")
		cancel()
		require.NoError(t, <-pipeline.Done())
		pid := app.PID(os.Getpid())
		require.Contains(t, criteria.processes, pid)
		id = criteria.processes[pid]
	})
	return id
}

func publishSDKIdentity(t *testing.T, name, namespace string) {
	t.Helper()
	stringAttribute := func(key, value string) *commonpb.KeyValue {
		return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{
			Value: &commonpb.AnyValue_StringValue{StringValue: value},
		}}
	}
	payload, err := proto.Marshal(&ctxpb.ProcessContext{Resource: &resourcepb.Resource{
		Attributes: []*commonpb.KeyValue{stringAttribute("service.name", name), stringAttribute("service.namespace", namespace)},
	}})
	require.NoError(t, err)
	const headerSize = 32
	size := headerSize + len(payload)
	fd, err := unix.MemfdCreate("OTEL_CTX", unix.MFD_CLOEXEC)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
	require.NoError(t, unix.Ftruncate(fd, int64(size)))
	mem, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Munmap(mem)) })
	// OTEL_CTX v2 header, followed by the serialized ProcessContext.
	copy(mem, "OTEL_CTX")
	binary.NativeEndian.PutUint32(mem[8:12], 2)
	binary.NativeEndian.PutUint32(mem[12:16], uint32(len(payload)))
	binary.NativeEndian.PutUint64(mem[16:24], 1) // publication timestamp
	binary.NativeEndian.PutUint64(mem[24:32], uint64(uintptr(unsafe.Pointer(&mem[headerSize]))))
	copy(mem[headerSize:], payload)
}
