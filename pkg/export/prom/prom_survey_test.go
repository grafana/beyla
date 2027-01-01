package prom

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export/connector"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"

	"github.com/grafana/beyla/v3/pkg/export/internal/survey"
)

func TestSurveyPrometheusLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		reporter, err := newSurveyReporter(ctx, &global.ContextInfo{Prometheus: &connector.PrometheusManager{}},
			&prom.PrometheusConfig{Port: 9090, ExtraResourceLabels: []string{"survey_state"}},
			time.Minute, msg.NewQueue[exec.ProcessEvent]())
		require.NoError(t, err)
		registry := prometheus.NewRegistry()
		registry.MustRegister(reporter.surveyInfo)
		events := make(chan exec.ProcessEvent)
		go survey.Run(ctx, events, reporter.retention, reporter.createSurveyInfo, reporter.deleteSurveyInfo)
		defer close(events)

		send := func(pid app.PID, created bool, host, instance string) {
			event := exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: exec.New(exec.Init{
				Pid: pid, Service: svc.Attrs{UID: svc.UID{Name: "worker", Instance: instance}, HostName: host},
			})}
			if created {
				event.Type = exec.ProcessEventCreated
			}
			events <- event
			synctest.Wait()
		}
		type series struct {
			state, host, instance string
		}
		check := func(want ...series) {
			t.Helper()
			families, err := registry.Gather()
			require.NoError(t, err)
			if len(want) == 0 {
				require.Empty(t, families)
				return
			}
			require.Len(t, families, 1)
			require.Equal(t, "survey_info", families[0].GetName())
			var got []series
			for _, metric := range families[0].GetMetric() {
				require.Equal(t, float64(1), metric.GetGauge().GetValue())
				labels := make(map[string]string)
				for _, label := range metric.GetLabel() {
					labels[label.GetName()] = label.GetValue()
				}
				got = append(got, series{labels["survey_state"], labels["host_name"], labels["instance"]})
			}
			require.ElementsMatch(t, want, got)
		}

		send(101, true, "old-host", "worker-1")
		send(102, true, "old-host", "worker-1")
		send(102, true, "updated-host", "worker-1")
		check(series{"present", "updated-host", "worker-1"})
		send(101, false, "", "")
		check(series{"present", "updated-host", "worker-1"})
		send(102, false, "", "")
		check(series{"recently_absent", "updated-host", "worker-1"})
		time.Sleep(30 * time.Second)
		send(103, true, "new-host", "worker-1")
		check(series{"present", "new-host", "worker-1"})
		time.Sleep(time.Minute)
		synctest.Wait()
		check(series{"present", "new-host", "worker-1"})
		send(103, false, "", "")
		time.Sleep(time.Minute)
		synctest.Wait()
		check()

		send(201, true, "host", "worker-201")
		send(202, true, "host", "worker-202")
		send(201, false, "", "")
		absentFirst := series{"recently_absent", "host", "worker-201"}
		absentSecond := series{"recently_absent", "host", "worker-202"}
		check(absentFirst, series{"present", "host", "worker-202"})
		time.Sleep(30 * time.Second)
		send(202, false, "", "")
		check(absentFirst, absentSecond)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		check(absentSecond)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		check()
	})
}
