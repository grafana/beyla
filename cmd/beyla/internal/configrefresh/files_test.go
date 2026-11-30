package configrefresh

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/services"

	"github.com/grafana/beyla/v3/pkg/beyla"
)

func v2RulesConfig(port int) []byte {
	return fmt.Appendf(nil, `
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match:
            process:
              open_ports: "%d"
`, port)
}

func v2TracesConfig(port int) []byte {
	return fmt.Appendf(nil, `
file_format: "1.0"
tracer_provider:
  processors:
    - batch:
        exporter:
          otlp_http:
            endpoint: http://localhost:4318
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
      rules:
        - action: include
          match:
            process:
              open_ports: "%d"
`, port)
}

func matchesPort(criteria []services.Selector, port int) bool {
	for _, criterion := range criteria {
		if criterion.GetOpenPorts().Matches(port) {
			return true
		}
	}
	return false
}

func startupFiles(t *testing.T, files []beyla.ConfigFile) *beyla.Config {
	t.Helper()
	cfg, _, err := beyla.LoadConfigFiles(files)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	return cfg
}

func acceptUpdates(ctx context.Context, updates *services.CriteriaUpdates) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case update := <-updates.Requests():
				updates.Complete(update, nil)
			}
		}
	}()
}

func TestRefresher_V2Document(t *testing.T) {
	initial := oneFile(v2TracesConfig(8080))
	refresher, err := New(startupFiles(t, initial), initial)
	require.NoError(t, err)
	updates := refresher.Updater().Updates()
	acceptUpdates(t.Context(), updates)

	require.NoError(t, refresher.Refresh(t.Context(), v2TracesConfig(9090)))
	criteria, _ := updates.Current()
	require.True(t, matchesPort(criteria, 9090))
	require.False(t, matchesPort(criteria, 8080))

	incompatible := bytes.Replace(v2TracesConfig(9090), []byte("localhost:4318"), []byte("collector:4318"), 1)
	require.ErrorContains(t, refresher.Refresh(t.Context(), incompatible), "restart Beyla")
}

func TestConfigFilesWatcher(t *testing.T) {
	dir := t.TempDir()
	basePath, overlayPath := filepath.Join(dir, "base.yml"), filepath.Join(dir, "overlay.yml")
	initial := []beyla.ConfigFile{
		{Path: basePath, Data: watcherConfig(8080)},
		{Path: overlayPath, Data: v2RulesConfig(9090)},
	}
	for _, file := range initial {
		require.NoError(t, os.WriteFile(file.Path, file.Data, 0o600))
	}

	refresher, err := New(startupFiles(t, initial), initial)
	require.NoError(t, err)
	updates := refresher.Updater().Updates()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	acceptUpdates(ctx, updates)

	ticks := make(chan time.Time)
	records := make(chan slog.Record, 10)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchConfigFiles(ctx, initial, refresher.Load, refresher.Apply, slog.New(configWatchLog{records: records}), ticks)
	}()
	pollChange := func() {
		ticks <- time.Now()
		ticks <- time.Now()
	}

	criteria, _ := updates.Current()
	require.True(t, matchesPort(criteria, 9090))

	// A change in the v2 document reloads all the files.
	require.NoError(t, os.WriteFile(overlayPath, v2RulesConfig(7070), 0o600))
	pollChange()
	require.Equal(t, slog.LevelInfo, readConfigLog(t, records).Level)
	criteria, _ = updates.Current()
	require.True(t, matchesPort(criteria, 7070))
	require.False(t, matchesPort(criteria, 9090))

	// A change in the v1 file too.
	incompatible := bytes.Replace(watcherConfig(8080), []byte("localhost:4318"), []byte("collector:4318"), 1)
	require.NoError(t, os.WriteFile(basePath, incompatible, 0o600))
	pollChange()
	failure := readConfigLog(t, records)
	require.Equal(t, slog.LevelError, failure.Level)
	require.Contains(t, recordError(failure), "otel_traces_export.endpoint")

	// A missing file keeps the running configuration.
	require.NoError(t, os.WriteFile(basePath, watcherConfig(8080), 0o600))
	require.NoError(t, os.Remove(overlayPath))
	pollChange()
	require.Equal(t, slog.LevelError, readConfigLog(t, records).Level)
	criteria, _ = updates.Current()
	require.True(t, matchesPort(criteria, 7070))

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("config watcher did not stop")
	}
}

func recordError(record slog.Record) string {
	var message string
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "error" {
			message = attr.Value.String()
			return false
		}
		return true
	})
	return message
}
