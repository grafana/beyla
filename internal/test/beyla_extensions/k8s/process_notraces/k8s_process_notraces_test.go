//go:build ignore

package prom

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	k8sclient "sigs.k8s.io/e2e-framework/klient/k8s"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"

	"github.com/grafana/beyla/v3/internal/test/integration/components/docker"
	"github.com/grafana/beyla/v3/internal/test/integration/components/kube"
	"github.com/grafana/beyla/v3/internal/test/integration/components/promtest"
	k8s "github.com/grafana/beyla/v3/internal/test/integration/k8s/common"
	"github.com/grafana/beyla/v3/internal/test/integration/k8s/common/testpath"
	"github.com/grafana/beyla/v3/internal/test/tools"
)

var cluster *kube.Kind

// TestMain is run once before all the tests in the package. If you need to mount a different cluster for
// a different test suite, you should add a new TestMain in a new package together with the new test suite
func TestMain(m *testing.M) {
	root := tools.ProjectDir()
	obiRoot := path.Join(root, ".obi-src")
	// OBI components (testserver, pinger, httppinger) require .obi-src as build context (internal/test/, go.mod)
	if err := docker.Build(os.Stdout, obiRoot,
		docker.ImageBuild{Tag: "testserver:dev", Dockerfile: k8s.DockerfileTestServer},
		docker.ImageBuild{Tag: "grpcpinger:dev", Dockerfile: k8s.DockerfilePinger},
		docker.ImageBuild{Tag: "httppinger:dev", Dockerfile: k8s.DockerfileHTTPPinger},
	); err != nil {
		slog.Error("can't build OBI docker images", "error", err)
		os.Exit(-1)
	}
	if err := docker.Build(os.Stdout, root,
		docker.ImageBuild{Tag: "beyla:dev", Dockerfile: k8s.DockerfileBeyla},
	); err != nil {
		slog.Error("can't build Beyla docker image", "error", err)
		os.Exit(-1)
	}

	cluster = kube.NewKind("test-kind-cluster-process-notraces",
		kube.KindConfig(testpath.Manifests+"/00-kind.yml"),
		kube.LocalImage("testserver:dev"),
		kube.LocalImage("beyla:dev"),
		kube.Deploy(testpath.Manifests+"/01-volumes.yml"),
		kube.Deploy(testpath.Manifests+"/01-serviceaccount.yml"),
		kube.Deploy(testpath.Manifests+"/02-prometheus-promscrape.yml"),
		kube.Deploy(testpath.Manifests+"/05-uninstrumented-service.yml"),
		kube.Deploy(testpath.Manifests+"/06-beyla-all-processes.yml"),
	)

	cluster.Run(m)
}

// will test that process metrics are decorated correctly with all the metadata, even when
// Beyla hasn't instrumented still any single trace
func TestProcessMetrics_NoTraces(t *testing.T) {
	cluster.TestEnv().Test(t,
		waitForSomeMetrics(),
		k8s.FeatureProcessMetricsDecoration(nil))
}

func TestServiceIdentityChangesSettingsForRetainedPID(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	processForJob := func(job string, timeout time.Duration) map[string]string {
		t.Helper()
		query := fmt.Sprintf(`process_memory_usage_bytes{k8s_deployment_name="otherinstance",job=%q}`, job)
		var labels map[string]string
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			results, err := pq.Query(query)
			require.NoError(ct, err)
			require.Len(ct, results, 1, "waiting for %s", query)
			labels = results[0].Metric
		}, timeout, time.Second)
		return labels
	}

	// The deployment rule already instruments this PID before it acquires a matching identity.
	before := processForJob("default/otherinstance", 5*time.Minute)
	require.NotEmpty(t, before["process_pid"])
	require.NotEmpty(t, before["k8s_pod_uid"])
	client, err := cluster.TestEnv().EnvConf().NewClient()
	require.NoError(t, err)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: before["k8s_pod_name"], Namespace: "default"}}
	setIdentity := func(name, namespace *string) error {
		annotations := map[string]*string{
			"resource.opentelemetry.io/service.name":      name,
			"resource.opentelemetry.io/service.namespace": namespace,
		}
		data, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": annotations}})
		require.NoError(t, err)
		return client.Resources().Patch(t.Context(), pod, k8sclient.Patch{PatchType: types.MergePatchType, Data: data})
	}
	require.NoError(t, setIdentity(ptr.To("payment"), ptr.To("shop")))
	defer func() { assert.NoError(t, setIdentity(nil, nil)) }()

	// Only the matching rule can supply "reported-payment". Applying its fixed name
	// to a retained PID requires handling the conflict returned by the real OBI matcher.
	matched := processForJob("shop/reported-payment", time.Minute)
	require.Equal(t, before["process_pid"], matched["process_pid"])
	require.Equal(t, before["k8s_pod_uid"], matched["k8s_pod_uid"])

	require.NoError(t, setIdentity(ptr.To("payment"), ptr.To("warehouse")))
	// A new namespace makes this series distinguishable from the original baseline.
	unmatched := processForJob("warehouse/payment", time.Minute)
	require.Equal(t, before["process_pid"], unmatched["process_pid"])
	require.Equal(t, before["k8s_pod_uid"], unmatched["k8s_pod_uid"])
}

const prometheusHostPort = "localhost:39090"

func waitForSomeMetrics() features.Feature {
	return features.New("wait for some metrics to appear before starting the actual test").
		Assess("smoke test", func(ctx context.Context, t *testing.T, config *envconf.Config) context.Context {
			pq := promtest.Client{HostPort: prometheusHostPort}
			// timeout needs to be high, as the K8s cluster needs to be spinned up at this right moment
			require.EventuallyWithT(t, func(t *assert.CollectT) {
				results, err := pq.Query("process_cpu_time_seconds_total")
				require.NoError(t, err)
				require.NotEmpty(t, results)
			}, 5*time.Minute, time.Second)
			return ctx
		}).Feature()
}
