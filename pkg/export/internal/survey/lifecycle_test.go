package survey

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func processEvent(kind exec.ProcessEventType, pid app.PID, attrs svc.Attrs) exec.ProcessEvent {
	return exec.ProcessEvent{Type: kind, File: exec.New(exec.Init{Pid: pid, Service: attrs})}
}

func TestSurveyContainerIdentityAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type point struct {
			pod, container, state, runtimeID string
		}
		var mu sync.Mutex
		points := map[point]bool{}
		toPoint := func(attrs *svc.Attrs, state string) point {
			return point{attrs.Metadata[attr.K8sPodUID], attrs.Metadata[attr.K8sContainerName], state, attrs.RuntimeContainerID}
		}
		events := make(chan exec.ProcessEvent)
		go Run(t.Context(), events, time.Minute,
			func(attrs *svc.Attrs, state string) {
				mu.Lock()
				defer mu.Unlock()
				points[toPoint(attrs, state)] = true
			},
			func(attrs *svc.Attrs, state string) {
				mu.Lock()
				defer mu.Unlock()
				delete(points, toPoint(attrs, state))
			})
		defer close(events)
		check := func(want map[point]bool) {
			t.Helper()
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, want, points)
		}

		send := func(kind exec.ProcessEventType, pid app.PID, pod, container, runtimeID string) {
			// Use the same service UID to isolate the effect of informer metadata.
			events <- processEvent(kind, pid, svc.Attrs{
				UID: svc.UID{Name: "worker", Instance: "shop.worker.app"},
				Metadata: map[attr.Name]string{
					attr.K8sPodUID: pod, attr.K8sContainerName: container,
				},
				RuntimeContainerID: runtimeID,
			})
			synctest.Wait()
		}

		send(exec.ProcessEventCreated, 1, "old-pod", "app", "old-container")
		send(exec.ProcessEventTerminated, 1, "", "", "")
		send(exec.ProcessEventCreated, 2, "new-pod", "app", "replacement")
		send(exec.ProcessEventCreated, 3, "new-pod", "sidecar", "sidecar")
		check(map[point]bool{
			{"old-pod", "app", recentlyAbsent, "old-container"}: true,
			{"new-pod", "app", present, "replacement"}:          true,
			{"new-pod", "sidecar", present, "sidecar"}:          true,
		})

		time.Sleep(20 * time.Second)
		send(exec.ProcessEventCreated, 4, "old-pod", "app", "restarted-container")
		send(exec.ProcessEventTerminated, 4, "", "", "")
		time.Sleep(40 * time.Second) // The first deadline for old-pod is now stale.
		synctest.Wait()
		check(map[point]bool{
			{"old-pod", "app", recentlyAbsent, "restarted-container"}: true,
			{"new-pod", "app", present, "replacement"}:                true,
			{"new-pod", "sidecar", present, "sidecar"}:                true,
		})

		time.Sleep(20 * time.Second)
		synctest.Wait()
		check(map[point]bool{
			{"new-pod", "app", present, "replacement"}: true,
			{"new-pod", "sidecar", present, "sidecar"}: true,
		})
	})
}

func TestSurveyMetadataReassignment(t *testing.T) {
	points := map[svc.UID]string{}
	state := lifecycle{
		retention: time.Minute, pids: map[app.PID]identity{}, services: map[identity]*service{},
		set:    func(attrs *svc.Attrs, state string) { points[attrs.UID] = state },
		remove: func(attrs *svc.Attrs, _ string) { delete(points, attrs.UID) },
	}
	now := time.Now()
	old := svc.Attrs{UID: svc.UID{Name: "before"}}
	updated := svc.Attrs{UID: svc.UID{Name: "after"}}
	state.onEvent(processEvent(exec.ProcessEventCreated, 1, old), now)
	state.onEvent(processEvent(exec.ProcessEventCreated, 2, old), now)
	state.onEvent(processEvent(exec.ProcessEventCreated, 1, updated), now)
	require.Equal(t, map[svc.UID]string{updated.UID: present}, points)
	state.onEvent(processEvent(exec.ProcessEventTerminated, 1, old), now)
	require.Equal(t, map[svc.UID]string{updated.UID: present}, points)
	state.onEvent(processEvent(exec.ProcessEventTerminated, 2, old), now)
	require.Equal(t, map[svc.UID]string{updated.UID: recentlyAbsent}, points)
}

func TestSurveySinglePIDReuseAcrossPods(t *testing.T) {
	points := map[string]string{}
	state := lifecycle{
		retention: time.Minute, pids: map[app.PID]identity{}, services: map[identity]*service{},
		set:    func(a *svc.Attrs, status string) { points[a.Metadata[attr.K8sPodUID]] = status },
		remove: func(a *svc.Attrs, _ string) { delete(points, a.Metadata[attr.K8sPodUID]) },
	}
	old := svc.Attrs{Metadata: map[attr.Name]string{attr.K8sPodUID: "old"}}
	next := svc.Attrs{Metadata: map[attr.Name]string{attr.K8sPodUID: "new"}}
	now := time.Now()
	state.onEvent(processEvent(exec.ProcessEventCreated, 1, old), now.Add(-time.Minute))
	state.onEvent(processEvent(exec.ProcessEventCreated, 1, next), now)
	state.expire(now.Add(time.Minute - time.Nanosecond))
	require.Equal(t, map[string]string{"old": recentlyAbsent, "new": present}, points)
	state.expire(now.Add(time.Minute))
	require.Equal(t, map[string]string{"new": present}, points)
}

func TestSurveyContainerEnrichmentAndReuse(t *testing.T) {
	points := map[string]string{}
	state := lifecycle{
		retention: time.Minute, pids: map[app.PID]identity{}, services: map[identity]*service{},
		set:    func(a *svc.Attrs, status string) { points[a.Metadata[attr.K8sContainerName]] = status },
		remove: func(a *svc.Attrs, _ string) { delete(points, a.Metadata[attr.K8sContainerName]) },
	}
	now := time.Now()
	discover := func(container string) {
		attrs := svc.Attrs{Metadata: map[attr.Name]string{attr.K8sPodUID: "pod", attr.K8sContainerName: container}}
		state.onEvent(processEvent(exec.ProcessEventCreated, 1, attrs), now)
	}
	discover("")
	discover("app")
	require.Equal(t, map[string]string{"app": present}, points)
	discover("sidecar")
	require.Equal(t, map[string]string{"app": recentlyAbsent, "sidecar": present}, points)
}

func TestSurveyPIDReuseAcrossPods(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		events := make(chan exec.ProcessEvent)
		points := map[string]string{}
		go Run(ctx, events, time.Minute,
			func(a *svc.Attrs, state string) { points[a.Metadata[attr.K8sPodUID]] = state },
			func(a *svc.Attrs, _ string) { delete(points, a.Metadata[attr.K8sPodUID]) })

		old := svc.Attrs{Metadata: map[attr.Name]string{attr.K8sPodUID: "old"}}
		next := svc.Attrs{Metadata: map[attr.Name]string{attr.K8sPodUID: "new"}}
		events <- processEvent(exec.ProcessEventCreated, 1, old)
		events <- processEvent(exec.ProcessEventCreated, 2, old)
		events <- processEvent(exec.ProcessEventCreated, 1, next)
		events <- processEvent(exec.ProcessEventTerminated, 1, next)
		synctest.Wait()
		require.Equal(t, map[string]string{"old": present, "new": recentlyAbsent}, points)

		time.Sleep(30 * time.Second)
		events <- processEvent(exec.ProcessEventTerminated, 2, old)
		synctest.Wait()
		time.Sleep(30 * time.Second)
		synctest.Wait()
		require.Equal(t, map[string]string{"old": recentlyAbsent}, points)
		cancel()
		synctest.Wait()
	})
}

func TestSurveyRetentionBound(t *testing.T) {
	state := lifecycle{
		retention: time.Minute, pids: map[app.PID]identity{}, services: map[identity]*service{},
		set: func(*svc.Attrs, string) {}, remove: func(*svc.Attrs, string) {},
	}
	now := time.Now()
	for i := range maxAbsentServices + 1 {
		attrs := svc.Attrs{UID: svc.UID{Name: fmt.Sprint(i)}}
		state.onEvent(processEvent(exec.ProcessEventCreated, 1, attrs), now)
		state.onEvent(processEvent(exec.ProcessEventTerminated, 1, attrs), now)
	}
	require.Len(t, state.services, maxAbsentServices)
	require.NotContains(t, state.services, identity{uid: svc.UID{Name: "0"}})
	require.Empty(t, state.pids)
	state.expire(now.Add(time.Minute))
	require.Empty(t, state.services)
}

func TestSurveyRetentionKeepsLatestThreePerServiceNamespace(t *testing.T) {
	points := map[svc.UID]string{}
	state := lifecycle{
		retention: time.Minute, pids: map[app.PID]identity{}, services: map[identity]*service{},
		set:    func(attrs *svc.Attrs, state string) { points[attrs.UID] = state },
		remove: func(attrs *svc.Attrs, _ string) { delete(points, attrs.UID) },
	}
	now := time.Now()
	other := svc.UID{Namespace: "other", Name: "worker", Instance: "backup"}
	active := svc.UID{Namespace: "shop", Name: "worker", Instance: "active"}
	old := svc.UID{Namespace: "shop", Name: "worker", Instance: "old"}
	first := svc.UID{Namespace: "shop", Name: "worker", Instance: "first"}
	second := svc.UID{Namespace: "shop", Name: "worker", Instance: "second"}
	third := svc.UID{Namespace: "shop", Name: "worker", Instance: "third"}
	state.onEvent(processEvent(exec.ProcessEventCreated, 2, svc.Attrs{UID: active}), now)
	for _, id := range []svc.UID{other, old, first, second, third} {
		attrs := svc.Attrs{UID: id}
		state.onEvent(processEvent(exec.ProcessEventCreated, 1, attrs), now)
		state.onEvent(processEvent(exec.ProcessEventTerminated, 1, attrs), now)
	}
	require.Equal(t, map[svc.UID]string{
		other: recentlyAbsent, active: present, first: recentlyAbsent,
		second: recentlyAbsent, third: recentlyAbsent,
	}, points)

	// Reviving an instance frees its slot, so the next departure needs no eviction.
	state.onEvent(processEvent(exec.ProcessEventCreated, 3, svc.Attrs{UID: first}), now)
	state.onEvent(processEvent(exec.ProcessEventCreated, 1, svc.Attrs{UID: old}), now)
	state.onEvent(processEvent(exec.ProcessEventTerminated, 1, svc.Attrs{UID: old}), now)
	require.Equal(t, map[svc.UID]string{
		other: recentlyAbsent, active: present, first: present,
		second: recentlyAbsent, third: recentlyAbsent, old: recentlyAbsent,
	}, points)
	state.expire(now.Add(time.Minute))
	require.Equal(t, map[svc.UID]string{active: present, first: present}, points)
}

func TestSurveyRetentionDisabled(t *testing.T) {
	state := lifecycle{
		pids: map[app.PID]identity{}, services: map[identity]*service{},
		set:    func(_ *svc.Attrs, state string) { require.Equal(t, present, state) },
		remove: func(_ *svc.Attrs, state string) { require.Equal(t, present, state) },
	}
	now := time.Now()
	attrs := svc.Attrs{UID: svc.UID{Name: "worker"}}
	state.onEvent(processEvent(exec.ProcessEventCreated, 1, attrs), now)
	state.onEvent(processEvent(exec.ProcessEventTerminated, 1, attrs), now)
	require.Empty(t, state.services)
	require.Empty(t, state.pids)
	require.Zero(t, state.absent.Len())
}

func TestSurveySnapshot(t *testing.T) {
	a := svc.Attrs{UID: svc.UID{Name: "worker", Namespace: "shop", Instance: "pod"},
		HostName: "host", RuntimeContainerID: "container", Metadata: map[attr.Name]string{attr.K8sPodUID: "pod"},
		EnvVars: map[string]string{resourceEnv: "region=west", "UNRELATED": "ignored"}}
	saved := snapshot(a)
	a.EnvVars[resourceEnv] = "region=east"
	a.EnvVars = map[string]string{resourceEnv: "region=west"}
	require.Equal(t, &a, saved.serviceAttrs())
	require.Nil(t, (&seriesAttrs{}).serviceAttrs().EnvVars)
}
