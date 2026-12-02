package discover

import (
	"context"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func kubernetesIdentityEvents(store *kube.Store, interval time.Duration, input *msg.Queue[[]surveyMatch], output *msg.Queue[exec.ProcessEvent]) swarm.InstanceFunc {
	in := input.Subscribe()
	return swarm.DirectInstance(func(ctx context.Context) {
		defer output.Close()
		tick := time.NewTicker(interval)
		defer tick.Stop()
		candidates := map[app.PID]*podIdentityCandidate{}
		emit := func(event *exec.ProcessEvent) {
			if event != nil {
				output.SendCtx(ctx, *event)
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				for _, c := range candidates {
					emit(c.refresh(store))
				}
			case batch, ok := <-in:
				if !ok {
					return
				}
				for _, ev := range batch {
					p := ev.Obj.Process
					if ev.Type == obiDiscover.EventDeleted {
						if c := candidates[p.Pid]; c != nil {
							emit(c.withdraw())
							delete(candidates, p.Pid)
						}
						continue
					}
					if c := newPodIdentityCandidate(p); c != nil {
						candidates[p.Pid] = c
						emit(c.refresh(store))
					}
				}
			}
		}
	})
}

type podIdentityCandidate struct {
	containerID string
	process     exec.Init
	pod         *informer.ObjectMeta
	published   *exec.FileInfo
}

func newPodIdentityCandidate(p *services.ProcessInfo) *podIdentityCandidate {
	// The enriched watcher has already associated the process with a pod.
	// ProcessMatch omits the container ID. Read it once to distinguish
	// containers even when sidecars share a PID namespace.
	start, err := processStartTime(p.Pid)
	if err != nil {
		return nil
	}
	info, err := kube.InfoForPID(p.Pid)
	if err != nil {
		return nil
	}
	dev, ino, err := obiDiscover.FindINodeForPID(p.Pid)
	if err != nil {
		return nil
	}
	return &podIdentityCandidate{
		containerID: info.ContainerID,
		process:     exec.Init{Pid: p.Pid, Ppid: p.PPid, StartTime: start, Dev: dev, Ino: ino},
	}
}

func (c *podIdentityCandidate) refresh(store *kube.Store) *exec.ProcessEvent {
	pod := store.PodByContainerID(c.containerID)
	if pod == nil {
		c.pod = nil
		return c.withdraw()
	}
	// An informer update replaces the pod snapshot.
	if c.pod == pod.Meta {
		return nil
	}
	c.pod = pod.Meta
	for _, container := range c.pod.Pod.Containers {
		if container.Id == c.containerID {
			name, ns := store.ServiceNameNamespaceForMetadata(c.pod, container.Name)
			uid := svc.UID{Name: name, Namespace: ns}
			if c.published != nil && uid == c.process.Service.UID {
				return nil
			}
			c.process.Service.UID = uid
			c.published = exec.New(c.process)
			return &exec.ProcessEvent{Type: exec.ProcessEventCreated, File: c.published}
		}
	}
	return c.withdraw()
}

func (c *podIdentityCandidate) withdraw() *exec.ProcessEvent {
	if c.published == nil {
		return nil
	}
	event := &exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: c.published}
	c.published = nil
	return event
}
