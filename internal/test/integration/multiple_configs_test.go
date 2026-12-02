//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ti "go.opentelemetry.io/obi/pkg/test/integration"

	"github.com/grafana/beyla/v3/internal/test/tools/docker"
	"github.com/grafana/beyla/v3/internal/test/tools/promtest"
)

const (
	multipleConfigsGoServer     = "http://localhost:8080"
	multipleConfigsPythonServer = "http://localhost:8380"

	// Beyla names the services after their executables.
	goServerMetrics     = `service_name="testserver",http_route="/basic/:rnd"`
	pythonServerMetrics = `service_name="main"`
)

// TestMultipleConfigFiles starts Beyla with a v1 file from the -config argument and a v2 file
// from BEYLA_CONFIG_PATH, which overrides it. See configs/multiple-configs.
func TestMultipleConfigFiles(t *testing.T) {
	// The test modifies the v2 file, so Beyla reads a copy.
	configDir := t.TempDir()
	require.NoError(t, os.Chmod(configDir, 0o755))
	for _, name := range []string{"beyla-config-v1.yml", "beyla-config-v2.yml"} {
		data, err := os.ReadFile(path.Join(pathRoot, "internal", "test", "integration", "configs", "multiple-configs", name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(configDir, name), data, 0o644))
	}

	require.NoError(t, os.MkdirAll(pathOutput, 0o755))
	compose, err := docker.ComposeSuite("compose/docker-compose-multiple-configs.yml", path.Join(pathOutput, "test-suite-multiple-configs.log"))
	require.NoError(t, err)
	compose.Env = append(compose.Env, "MULTICONFIG_DIR="+configDir)
	t.Cleanup(func() { assert.NoError(t, compose.Close()) })
	require.NoError(t, compose.Up())

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go sendRequests(ctx, multipleConfigsGoServer+"/basic/123")
	go sendRequests(ctx, multipleConfigsPythonServer+"/")
	previewURL := "http://" + localComposeAddress(t, compose, "testserver-preview", "8080") + "/basic/123"
	go sendRequests(ctx, previewURL)

	pq := promtest.Client{HostPort: prometheusHostPort}

	// Prometheus scrapes the port of the v2 file and the path of the v1 file, which config v2 can't
	// define. The route comes from the v1 file, and the selected server from the v2 file.
	if !t.Run("v2 file overrides v1 file", func(t *testing.T) {
		waitForRequestMetrics(t, &pq, goServerMetrics)
	}) {
		return
	}

	// Python matches the namespace of one include and the name of the other.
	// The preview runs the same Go binary and matches both predicates, but is explicitly excluded.
	if !t.Run("identity predicates and exclusions", func(t *testing.T) {
		ti.DoHTTPGet(t, previewURL, http.StatusOK)
		assertNoRequestMetrics(t, &pq, `service_name=~"main|testserver-preview"`)
	}) {
		return
	}

	t.Run("refresh selects the running Python service by identity", func(t *testing.T) {
		v2Path := filepath.Join(configDir, "beyla-config-v2.yml")
		v2, err := os.ReadFile(v2Path)
		require.NoError(t, err)
		// The capture rules are the last section of the file.
		v2 = append(v2, []byte(`        - action: include
          match:
            process:
              service_name_glob: ["main"]
              service_namespace_glob: ["multiple-configs"]
              open_ports: "8380"
`)...)
		replacement := v2Path + ".new"
		require.NoError(t, os.WriteFile(replacement, v2, 0o644))
		require.NoError(t, os.Rename(replacement, v2Path))

		waitForRequestMetrics(t, &pq, pythonServerMetrics)
		waitForRequestMetrics(t, &pq, goServerMetrics)
	})
}

// sendRequests keeps the servers busy, so a missing metric means that Beyla doesn't instrument them.
func sendRequests(ctx context.Context, url string) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return
			}
			// The response status doesn't matter, only the instrumented request.
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}
	}
}

func requestMetricsQuery(labels string) string {
	return fmt.Sprintf(`http_server_request_duration_seconds_count{service_namespace="multiple-configs",%s}`, labels)
}

func waitForRequestMetrics(t *testing.T, pq *promtest.Client, labels string) {
	t.Helper()
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(requestMetricsQuery(labels))
		require.NoError(ct, err)
		assert.NotEmpty(ct, results)
	}, testTimeout, 500*time.Millisecond)
}

func assertNoRequestMetrics(t *testing.T, pq *promtest.Client, labels string) {
	t.Helper()
	// The previous checks prove that Prometheus scrapes Beyla. Observe the absence over
	// several discovery polls and scrapes.
	require.Never(t, func() bool {
		results, err := pq.Query(requestMetricsQuery(labels))
		assert.NoError(t, err)
		return err != nil || len(results) != 0
	}, 10*time.Second, 500*time.Millisecond, "unexpected request metrics for %s", labels)
}
