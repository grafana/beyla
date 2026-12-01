package discover

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"text/template"
	"time"

	"github.com/prometheus/procfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/cloud"
	"go.opentelemetry.io/obi/pkg/docker"
	"go.opentelemetry.io/obi/pkg/ebpf"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/transform"

	beylasvc "github.com/grafana/beyla/v3/pkg/services"
)

func identityRule(name string) *services.GlobAttributes {
	glob := services.NewGlob(name)
	return &services.GlobAttributes{Metadata: services.MetadataGlobMap{beylasvc.ServiceName: &glob}}
}

func testProcess(t *testing.T) exec.Init {
	t.Helper()
	pid := app.PID(os.Getpid())
	start, err := processStartTime(pid)
	require.NoError(t, err)
	dev, ino, err := obiDiscover.FindINodeForPID(pid)
	require.NoError(t, err)
	return exec.Init{Pid: pid, Ppid: app.PID(os.Getppid()), StartTime: start, Dev: dev, Ino: ino, CmdExePath: "/bin/node"}
}

// Use the actual cloud inventory, decorator, and update channels. Only the two
// metadata sources and the final matcher acknowledgement are supplied by the test.
func TestLateIdentitySelection(t *testing.T) {
	file := exec.New(testProcess(t))
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		containers := &testDockerIdentity{}
		source := &testCloudIdentity{}
		inventory := cloud.NewInventory([]cloud.MetadataRefresher{source})
		byName := identityRule("payment")
		byName.Name = "reported"
		rules := ruleSet{include: []services.Selector{byName}, exclude: []services.Selector{identityRule("checkout")}}
		holder := services.NewCriteriaUpdatesWithSampler(rules.include, rules.exclude, nil)
		c := newIdentityCriteria(rules, nil, holder)
		swi := swarm.Instancer{}
		input := msg.NewQueue[[]obiDiscover.Event[ebpf.Instrumentable]]()
		base, resolved := msg.NewQueue[exec.ProcessEvent](), msg.NewQueue[exec.ProcessEvent]()
		events := resolved.Subscribe()
		swi.Add(identityProcessEvents(containers, nil, false, time.Second, input, base))
		swi.Add(transform.CloudProcessEventDecoratorProviderWithConfig(&global.ContextInfo{CloudMetaInventory: inventory}, nil, base, resolved))
		swi.Add(cloud.InventoryRefresherNode(inventory, time.Second))
		swi.Add(c.run(resolved, time.Second))
		graph, err := swi.Instance(ctx)
		require.NoError(t, err)
		graph.Start(ctx)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case update := <-holder.Requests():
					holder.Complete(update, nil)
				}
			}
		}()
		advance := func(name string, include, exclude bool) {
			t.Helper()
			time.Sleep(3 * time.Second)
			synctest.Wait()
			ev := <-events
			if name == "" {
				assert.Equal(t, exec.ProcessEventTerminated, ev.Type)
			} else {
				assert.Equal(t, name, ev.File.ServiceAttrs().UID.Name)
			}
			ins, outs := holder.Current()
			for _, check := range []struct {
				rules []services.Selector
				want  bool
			}{{ins, include}, {outs, exclude}} {
				if !check.want {
					assert.Empty(t, check.rules)
					continue
				}
				require.Len(t, check.rules, 1)
				pids, _ := check.rules[0].GetPIDs()
				assert.Equal(t, []app.PID{file.Pid()}, pids)
			}
			if include {
				assert.Equal(t, "reported", ins[0].GetName())
			}
		}
		ev := obiDiscover.Event[ebpf.Instrumentable]{Type: obiDiscover.EventCreated, Obj: ebpf.Instrumentable{FileInfo: file, Type: svc.InstrumentableGeneric}}
		input.Send([]obiDiscover.Event[ebpf.Instrumentable]{ev})
		advance("node", false, false)
		containers.available.Store(true)
		advance("payment", true, false)
		source.name.Store("checkout")
		advance("checkout", false, true)
		source.name.Store("shipping")
		advance("shipping", false, false)
		source.name.Store("")
		advance("payment", true, false)
		ev.Type = obiDiscover.EventDeleted
		input.Send([]obiDiscover.Event[ebpf.Instrumentable]{ev})
		advance("", false, false)
		assert.True(t, containers.invalidated.Load())
		cancel()
		<-graph.Done() //nolint:errcheck // Wait for all goroutines to stop.
	})
}

func TestKubernetesIdentitySelection(t *testing.T) {
	init := testProcess(t)
	newCandidate := func(containerID string, env map[string]string) *identityCandidate {
		init.Service.RuntimeContainerID = containerID
		file := exec.New(init)
		file.ApplyEnvVariables(env)
		file.ApplyServiceDefaults(svc.InstrumentableGeneric)
		return &identityCandidate{base: file}
	}
	notifier := meta.NewBaseNotifier(slog.Default())
	store := kube.NewStore(&notifier, kube.DefaultResourceLabels, nil, imetrics.NoopReporter{})
	pod := func(labels, annotations map[string]string) *informer.ObjectMeta {
		return &informer.ObjectMeta{
			Name: "orders-abc", Namespace: "production", Kind: "Pod", Labels: labels, Annotations: annotations,
			Pod: &informer.PodInfo{
				Owners: []*informer.Owner{{Kind: "Deployment", Name: "orders"}},
				Containers: []*informer.ContainerInfo{
					{Id: "sidecar-id", Name: "proxy", Env: map[string]string{kube.EnvServiceName: "proxy"}},
					{Id: "app-id", Name: "app"},
				},
			},
		}
	}
	byName := identityRule("pay*")
	ns := services.NewGlob("shop")
	byName.Metadata[beylasvc.ServiceNamespace] = &ns
	rules := ruleSet{include: []services.Selector{byName}, exclude: []services.Selector{identityRule("checkout")}}
	criteria := newIdentityCriteria(rules, nil, nil)
	candidate := newCandidate("app-id", nil)
	check := func(name, namespace string, included, excluded bool) {
		t.Helper()
		file := candidate.decorate(t.Context(), nil, store, false)
		require.NotNil(t, file)
		assert.Equal(t, name, file.ServiceAttrs().UID.Name)
		assert.Equal(t, namespace, file.ServiceAttrs().UID.Namespace)
		require.True(t, criteria.observe(exec.ProcessEvent{File: file}))
		got := rules.resolve(criteria.processes)
		assert.Equal(t, included, len(got.include) != 0)
		assert.Equal(t, excluded, len(got.exclude) != 0)
	}
	check("node", "", false, false)
	labels := map[string]string{"app.kubernetes.io/name": "payment", "app.kubernetes.io/part-of": "shop"}
	notifier.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: pod(labels, nil)})
	check("payment", "shop", true, false)
	notifier.Notify(&informer.Event{Type: informer.EventType_UPDATED, Resource: pod(labels, map[string]string{"team": "billing"})})
	require.Nil(t, candidate.decorate(t.Context(), nil, store, false))

	for _, tc := range []struct {
		candidate *identityCandidate
		name, ns  string
	}{
		{newCandidate("sidecar-id", nil), "proxy", "shop"},
		{newCandidate("app-id", map[string]string{"OTEL_SERVICE_NAME": "sdk"}), "sdk", "shop"},
		{newCandidate("app-id", map[string]string{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=explicit"}), "payment", "explicit"},
		{newCandidate("app-id", map[string]string{"OTEL_SERVICE_NAME": "sdk", "OTEL_RESOURCE_ATTRIBUTES": "service.namespace=explicit"}), "sdk", "explicit"},
	} {
		file := tc.candidate.decorate(t.Context(), nil, store, false)
		require.NotNil(t, file)
		assert.Equal(t, tc.name, file.ServiceAttrs().UID.Name)
		assert.Equal(t, tc.ns, file.ServiceAttrs().UID.Namespace)
	}
	notifier.Notify(&informer.Event{Type: informer.EventType_UPDATED, Resource: pod(labels, map[string]string{kube.ServiceNameAnnotation: "checkout"})})
	check("checkout", "shop", false, true)
	notifier.Notify(&informer.Event{Type: informer.EventType_UPDATED, Resource: pod(nil, nil)})
	check("orders", "production", false, false)
	notifier.Notify(&informer.Event{Type: informer.EventType_DELETED, Resource: pod(nil, nil)})
	check("node", "", false, false)

	withTemplate := meta.NewBaseNotifier(slog.Default())
	store = kube.NewStore(&withTemplate, kube.DefaultResourceLabels,
		template.Must(template.New("name").Parse("{{.Meta.Name}}-{{.ContainerName}}")), imetrics.NoopReporter{})
	withTemplate.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: pod(labels, nil)})
	check("orders-abc-app", "shop", false, false)
}

type testDockerIdentity struct{ available, invalidated atomic.Bool }

func (*testDockerIdentity) IsEnabled(context.Context) bool { return true }
func (d *testDockerIdentity) ContainerInfo(context.Context, app.PID) (docker.ContainerMeta, bool) {
	return docker.ContainerMeta{FullID: "container", Name: "raw", ComposeService: "payment"}, d.available.Load()
}
func (d *testDockerIdentity) InvalidatePID(app.PID) { d.invalidated.Store(true) }

type testCloudIdentity struct{ name atomic.Value }

func (*testCloudIdentity) Name() string { return "test" }
func (s *testCloudIdentity) Refresh(_ context.Context, snapshot *cloud.MetadataSnapshot) error {
	if name, _ := s.name.Load().(string); name != "" {
		snapshot.ServiceByContainerID["container"] = name
	}
	return nil
}

func TestRetainedIdentitySettings(t *testing.T) {
	for name, rollback := range map[string]bool{"reattach": false, "restore after failure": true} {
		t.Run(name, func(t *testing.T) {
			init := testProcess(t)
			fi := exec.New(init)
			target := init.Pid
			plain := &services.GlobAttributes{Path: services.NewGlob("*")}
			refined := identityRule("payment")
			refined.ExportModes.AllowTraces()
			rules := ruleSet{include: []services.Selector{plain, refined}}
			prior := rules.resolve(nil)
			holder := services.NewCriteriaUpdatesWithSampler(prior.include, prior.exclude, nil)
			c := newIdentityCriteria(rules, nil, holder)
			c.processes[target] = processIdentity{name: "payment", file: fi}
			c.changed[target] = true
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- c.reconcile(ctx) }()
			step := func(err error) services.CriteriaUpdate {
				t.Helper()
				select {
				case update := <-holder.Requests():
					holder.Complete(update, err)
					return update
				case <-ctx.Done():
					t.Fatal(ctx.Err())
					return services.CriteriaUpdate{}
				}
			}
			step(fmt.Errorf("service settings would change for PID %d; restart OBI to apply this configuration", target))
			worker := step(fmt.Errorf("service settings would change for PID %d; restart OBI to apply this configuration", target+1))
			require.Len(t, worker.Exclude, 1)
			pids, _ := worker.Exclude[0].GetPIDs()
			assert.Equal(t, []app.PID{target}, pids)
			staged := step(nil)
			require.Len(t, staged.Exclude, 1)
			pids, _ = staged.Exclude[0].GetPIDs()
			assert.Equal(t, []app.PID{target, target + 1}, pids)
			if rollback {
				fail := errors.New("admission failed")
				step(fail)
				restored := step(nil)
				assert.Equal(t, prior.include, restored.Include)
				assert.Equal(t, prior.exclude, restored.Exclude)
				require.ErrorIs(t, <-done, fail)
				return
			}
			admitted := step(nil)
			require.NoError(t, <-done)
			require.Len(t, admitted.Include, 2)
			assert.Empty(t, admitted.Exclude)
			assert.Equal(t, refined.ExportModes, admitted.Include[1].GetExportModes())
		})
	}
}

func TestIdentityRejectsStaleLifetime(t *testing.T) {
	init := testProcess(t)
	init.Service.UID.Name = "payment"
	file := exec.New(init)
	c := newIdentityCriteria(ruleSet{}, nil, nil)
	require.True(t, c.observe(exec.ProcessEvent{File: file}))
	for _, stale := range []exec.Init{
		{Pid: init.Pid, StartTime: init.StartTime + 1, Dev: init.Dev, Ino: init.Ino},
		{Pid: init.Pid, StartTime: init.StartTime, Dev: init.Dev, Ino: init.Ino + 1},
	} {
		old := exec.New(stale)
		assert.False(t, c.observe(exec.ProcessEvent{File: old}))
		assert.False(t, c.observe(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: old}))
		assert.Equal(t, "payment", c.processes[init.Pid].name)
	}
	proc, err := procfs.NewProc(int(init.Pid))
	require.NoError(t, err)
	oldEnough := minimumAgeFilter(0, obiDiscover.ProcessAgeFunc())
	next, events := identityProcessChanges(procfs.Procs{proc}, map[app.PID]processGeneration{init.Pid: {start: init.StartTime - 1}}, oldEnough)
	require.Len(t, events, 2)
	assert.Equal(t, obiDiscover.EventDeleted, events[0].Type)
	assert.Equal(t, obiDiscover.EventCreated, events[1].Type)
	_, events = identityProcessChanges(procfs.Procs{proc}, next, oldEnough)
	assert.Empty(t, events)
	require.True(t, c.observe(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: file}))
	assert.Empty(t, c.processes)
}

func TestIdentityDiscoveryMinimumAge(t *testing.T) {
	init := testProcess(t)
	proc, err := procfs.NewProc(int(init.Pid))
	require.NoError(t, err)
	procs := procfs.Procs{proc}
	const minAge = 5 * time.Second
	age := minAge - time.Nanosecond
	var checks int
	oldEnough := minimumAgeFilter(minAge, func(app.PID) time.Duration {
		checks++
		return age
	})

	// A young replacement must retire the previous lifetime immediately.
	seen := map[app.PID]processGeneration{init.Pid: {start: init.StartTime - 1}}
	seen, events := identityProcessChanges(procs, seen, oldEnough)
	require.Empty(t, seen)
	require.Len(t, events, 1)
	require.Equal(t, obiDiscover.EventDeleted, events[0].Type)
	seen, events = identityProcessChanges(procs, seen, oldEnough)
	require.Empty(t, events)

	age = minAge
	seen, events = identityProcessChanges(procs, seen, oldEnough)
	require.Len(t, events, 1)
	require.Equal(t, obiDiscover.EventCreated, events[0].Type)
	require.Equal(t, init.Pid, events[0].Obj.Process.Pid)
	_, events = identityProcessChanges(procs, seen, oldEnough)
	require.Empty(t, events)
	require.Equal(t, 3, checks, "stable candidates should bypass the age check")
}

func TestIdentityRulesOnConfigReload(t *testing.T) {
	init := testProcess(t)
	init.Service.UID.Name = "payment"
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		plain := &services.GlobAttributes{Path: services.NewGlob("/bin/initial")}
		initial := ruleSet{include: []services.Selector{plain}}
		logical := services.NewCriteriaUpdatesWithSampler(initial.include, nil, nil)
		matcher := services.NewCriteriaUpdatesWithSampler(initial.include, nil, nil)
		c := newIdentityCriteria(initial, logical, matcher)
		input := msg.NewQueue[exec.ProcessEvent]()
		run, err := c.run(input, time.Second)(ctx)
		require.NoError(t, err)
		go run(ctx)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case update := <-matcher.Requests():
					matcher.Complete(update, nil)
				}
			}
		}()
		assert.False(t, c.enabled.Load())
		rule := identityRule("payment")
		sampler := &services.SamplerConfig{Name: "always_off"}
		require.NoError(t, logical.ReplaceWithSampler(ctx, []services.Selector{rule}, nil, sampler))
		assert.True(t, c.enabled.Load())
		include, _ := logical.Current()
		assert.Same(t, rule, include[0])
		include, _ = matcher.Current()
		assert.Empty(t, include)

		input.Send(exec.ProcessEvent{File: exec.New(init)})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		include, _ = matcher.Current()
		require.Len(t, include, 1)
		pids, _ := include[0].GetPIDs()
		assert.Equal(t, []app.PID{init.Pid}, pids)
		assert.Same(t, sampler, matcher.Sampler())

		require.NoError(t, logical.Replace(ctx, initial.include, nil))
		assert.False(t, c.enabled.Load())
		include, _ = matcher.Current()
		assert.Equal(t, initial.include, include)
	})
}
