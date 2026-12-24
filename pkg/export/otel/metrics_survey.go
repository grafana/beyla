package otel

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export/otel/metric"
	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	meta "go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"

	"github.com/grafana/beyla/v3/pkg/export/internal/survey"
)

func smlog() *slog.Logger {
	return slog.With("component", "otel.SurveyMetricsReporter")
}

type SurveyMetricsReporter struct {
	surveyInfo instrument.Int64UpDownCounter

	nodeMeta      *meta.NodeMeta
	processEvents <-chan exec.ProcessEvent
	retention     time.Duration
}

func SurveyInfoMetrics(
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	retention time.Duration,
	processEventCh *msg.Queue[exec.ProcessEvent],
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !cfg.EndpointEnabled() {
			return swarm.EmptyRunFunc()
		}
		otelcfg.SetupInternalOTELSDKLogger(cfg.SDKLogLevel)

		mr, err := newSurveyMetricsReporter(ctx, ctxInfo, cfg, retention, processEventCh)
		if err != nil {
			return nil, fmt.Errorf("instantiating OTEL metrics reporter: %w", err)
		}

		return mr.watchForProcessEvents, nil
	}
}

func newSurveyMetricsReporter(
	ctx context.Context, ctxInfo *global.ContextInfo, cfg *otelcfg.MetricsConfig, retention time.Duration,
	processEventsQueue *msg.Queue[exec.ProcessEvent],
) (*SurveyMetricsReporter, error) {
	log := smlog()
	smr := &SurveyMetricsReporter{
		nodeMeta:      &ctxInfo.NodeMeta,
		retention:     retention,
		processEvents: processEventsQueue.Subscribe(msg.SubscriberName("processEvents")),
	}
	log.Debug("creating new Survey Metrics reporter")

	exporter, err := ctxInfo.OTELMetricsExporter.Instantiate(ctx)
	if err != nil {
		return nil, fmt.Errorf("instantiating OTEL Survey metrics exporter: %w", err)
	}

	provider := metric.NewMeterProvider(
		metric.WithResource(resource.Empty()),
		metric.WithReader(metric.NewPeriodicReader(exporter,
			metric.WithInterval(cfg.Interval))),
	)
	meter := provider.Meter(ReporterName)
	smr.surveyInfo, err = meter.Int64UpDownCounter(SurveyInfoMetricName)
	if err != nil {
		return nil, fmt.Errorf("creating survey info: %w", err)
	}

	return smr, nil
}

func (smr *SurveyMetricsReporter) watchForProcessEvents(ctx context.Context) {
	// Resource overrides can map several discovered identities to one OTLP series.
	owners := make(map[attribute.Distinct]int)
	survey.Run(ctx, smr.processEvents, smr.retention,
		func(service *svc.Attrs, state string) {
			attrs := smr.surveyAttributes(service, state)
			key := attrs.Equivalent()
			owners[key]++
			if owners[key] == 1 {
				smr.surveyInfo.Add(ctx, 1, instrument.WithAttributeSet(attrs))
			}
		},
		func(service *svc.Attrs, state string) {
			attrs := smr.surveyAttributes(service, state)
			key := attrs.Equivalent()
			if owners[key] > 1 {
				owners[key]--
			} else {
				delete(owners, key)
				smr.surveyInfo.Remove(ctx, instrument.WithAttributeSet(attrs))
			}
		},
	)
}

func (smr *SurveyMetricsReporter) surveyAttributes(service *svc.Attrs, state string) attribute.Set {
	attrs := append(otelcfg.GetAppResourceAttrs(smr.nodeMeta, service), otelcfg.ResourceAttrsFromEnv(service)...)
	attrs = append(attrs, attribute.String(survey.StateLabel, state))
	return attribute.NewSet(attrs...)
}
