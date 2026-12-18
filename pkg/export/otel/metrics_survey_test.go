package otel

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export/otel/metric"
	meta "go.opentelemetry.io/obi/pkg/metadata"
)

func TestSurveyOTLPLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		reader := metric.NewManualReader()
		provider := metric.NewMeterProvider(metric.WithReader(reader))
		defer func() { require.NoError(t, provider.Shutdown(ctx)) }()
		counter, err := provider.Meter(ReporterName).Int64UpDownCounter(SurveyInfoMetricName)
		require.NoError(t, err)
		events := make(chan exec.ProcessEvent)
		reporter := SurveyMetricsReporter{
			surveyInfo: counter, processEvents: events, retention: time.Minute, nodeMeta: &meta.NodeMeta{},
		}
		go reporter.watchForProcessEvents(ctx)
		defer close(events)

		sendWithAttrs := func(pid app.PID, created bool, attrs svc.Attrs) {
			event := exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: exec.New(exec.Init{
				Pid: pid, Service: attrs,
			})}
			if created {
				event.Type = exec.ProcessEventCreated
			}
			events <- event
			synctest.Wait()
		}
		send := func(pid app.PID, created bool, host string) {
			sendWithAttrs(pid, created, svc.Attrs{UID: svc.UID{Name: "worker", Instance: "worker-1"}, HostName: host})
		}
		type series struct {
			state, host, instance string
		}
		check := func(want ...series) {
			t.Helper()
			var data metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(ctx, &data))
			if len(want) == 0 {
				require.Empty(t, data.ScopeMetrics)
				return
			}
			require.Len(t, data.ScopeMetrics, 1)
			metrics := data.ScopeMetrics[0].Metrics
			require.Len(t, metrics, 1)
			require.Equal(t, "survey_info", metrics[0].Name)
			sum, ok := metrics[0].Data.(metricdata.Sum[int64])
			require.True(t, ok)
			var got []series
			for _, point := range sum.DataPoints {
				require.Equal(t, int64(1), point.Value)
				state, _ := point.Attributes.Value("survey_state")
				host, _ := point.Attributes.Value("host.name")
				instance, _ := point.Attributes.Value("service.instance.id")
				got = append(got, series{state.AsString(), host.AsString(), instance.AsString()})
			}
			require.ElementsMatch(t, want, got)
		}

		send(101, true, "old-host")
		send(102, true, "old-host")
		send(102, true, "updated-host")
		check(series{"present", "updated-host", "worker-1"})
		send(101, false, "")
		check(series{"present", "updated-host", "worker-1"})
		send(102, false, "")
		check(series{"recently_absent", "updated-host", "worker-1"})
		time.Sleep(30 * time.Second)
		send(103, true, "new-host")
		check(series{"present", "new-host", "worker-1"})
		time.Sleep(time.Minute)
		synctest.Wait()
		check(series{"present", "new-host", "worker-1"})
		send(103, false, "")
		time.Sleep(time.Minute)
		synctest.Wait()
		check()

		// Distinct discovered instances share an exported series after resource overrides.
		for _, pid := range []app.PID{201, 202} {
			sendWithAttrs(pid, true, svc.Attrs{
				UID:      svc.UID{Name: "worker", Instance: fmt.Sprint(pid)},
				HostName: "collision-host",
				EnvVars:  map[string]string{"OTEL_RESOURCE_ATTRIBUTES": "service.instance.id=worker,survey_state=custom"},
			})
		}
		active := series{"present", "collision-host", "worker"}
		absent := series{"recently_absent", "collision-host", "worker"}
		check(active)
		send(201, false, "")
		check(active, absent)
		time.Sleep(30 * time.Second)
		send(202, false, "")
		check(absent)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		check(absent)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		check()
	})
}
