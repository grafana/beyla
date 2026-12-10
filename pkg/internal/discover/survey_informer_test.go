package discover

import (
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/ebpf"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

type recordingProcessMetadataResolver struct {
	calls      int
	nameAtCall string
}

func (r *recordingProcessMetadataResolver) ResolveMetadata(_ svc.InstrumentableType, fi *exec.FileInfo) {
	r.calls++
	r.nameAtCall = fi.ServiceAttrs().UID.Name
	fi.SetAutoServiceName("orders")
	fi.SetAutoServiceNamespace("shop")
	fi.SetMetadata(map[attr.Name]string{"service.version": "1.2.3"})
}

func TestSurveyFetchMetadataUsesProcessMetadataOutsideKubernetes(t *testing.T) {
	resolver := &recordingProcessMetadataResolver{}
	instrumentable := ebpf.Instrumentable{
		Type: svc.InstrumentableNodejs,
		FileInfo: exec.New(exec.Init{
			CmdExePath: "/usr/bin/node",
		}),
	}
	s := surveyor{processMetadataResolver: resolver}

	s.fetchMetadata(&instrumentable)

	assert.Equal(t, 1, resolver.calls)
	assert.Empty(t, resolver.nameAtCall, "process metadata must be resolved before the executable-name fallback")
	service := instrumentable.FileInfo.ServiceAttrs()
	assert.Equal(t, "orders", service.UID.Name)
	assert.Equal(t, "shop", service.UID.Namespace)
	assert.Equal(t, "1.2.3", service.Metadata["service.version"])
	assert.Equal(t, svc.InstrumentableNodejs, service.SDKLanguage)
}

func TestSurveyFetchMetadataKeepsKubernetesDecorationPath(t *testing.T) {
	resolver := &recordingProcessMetadataResolver{}
	instrumentable := ebpf.Instrumentable{
		Type: svc.InstrumentableNodejs,
		FileInfo: exec.New(exec.Init{
			CmdExePath: "/usr/bin/node",
		}),
	}
	s := surveyor{
		store:                   &kube.Store{},
		processMetadataResolver: resolver,
	}

	s.fetchMetadata(&instrumentable)

	assert.Zero(t, resolver.calls)
	assert.Equal(t, "node", instrumentable.FileInfo.ServiceAttrs().UID.Name)
}

func TestSurveyDeletionCanDescribeALivePID(t *testing.T) {
	pid := app.PID(os.Getpid())
	file := exec.New(exec.Init{Pid: pid, CmdExePath: "/opt/worker"})
	matched := ebpf.Instrumentable{FileInfo: file}
	input := make(chan []obiDiscover.Event[ebpf.Instrumentable], 1)
	// Model the matcher output after the PID changes to an executable that
	// fails the survey selection. The PID is still running.
	input <- []obiDiscover.Event[ebpf.Instrumentable]{
		{Type: obiDiscover.EventCreated, Obj: matched},
		{Type: obiDiscover.EventDeleted, Obj: matched},
	}
	close(input)
	output := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(2))
	events := output.Subscribe(msg.SubscriberName("test"))
	s := surveyor{
		log: slog.Default(), input: input, output: output,
		processMetadataResolver: &recordingProcessMetadataResolver{},
	}
	s.run(t.Context())

	created, ok := <-events
	require.True(t, ok)
	require.Equal(t, exec.ProcessEventCreated, created.Type)
	require.Equal(t, pid, created.File.Pid())
	departed, ok := <-events
	require.True(t, ok)
	require.Equal(t, exec.ProcessEventTerminated, departed.Type)
	require.Equal(t, pid, departed.File.Pid())
	_, ok = <-events
	require.False(t, ok)
}
