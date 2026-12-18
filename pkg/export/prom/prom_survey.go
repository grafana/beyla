package prom

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/connector"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"

	"github.com/grafana/beyla/v3/pkg/export/internal/survey"
	otel2 "github.com/grafana/beyla/v3/pkg/export/otel"
)

type surveyMetricsReporter struct {
	processEvents <-chan exec.ProcessEvent

	surveyInfo *prometheus.GaugeVec

	promConnect *connector.PrometheusManager

	hostID string

	retention time.Duration

	kubeEnabled         bool
	dockerEnabled       bool
	extraMetadataLabels []attr.Name
}

func SurveyPrometheusEndpoint(
	ctx context.Context,
	ctxInfo *global.ContextInfo,
	cfg *prom.PrometheusConfig,
	retention time.Duration,
	processEventCh *msg.Queue[exec.ProcessEvent],
) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if !cfg.EndpointEnabled() {
			return swarm.EmptyRunFunc()
		}
		reporter, err := newSurveyReporter(ctx, ctxInfo, cfg, retention, processEventCh)
		if err != nil {
			return nil, fmt.Errorf("instantiating Prometheus endpoint: %w", err)
		}
		return reporter.reportMetrics, nil
	}
}

// nolint:cyclop
func newSurveyReporter(
	ctx context.Context,
	ctxInfo *global.ContextInfo,
	cfg *prom.PrometheusConfig,
	retention time.Duration,
	processEventCh *msg.Queue[exec.ProcessEvent],
) (*surveyMetricsReporter, error) {

	kubeEnabled := ctxInfo.K8sInformer.IsKubeEnabled()
	dockerEnabled := ctxInfo.DockerMetadata.IsEnabled(ctx)

	extraMetadataLabels := slices.DeleteFunc(parseExtraMetadata(cfg.ExtraResourceLabels), func(name attr.Name) bool {
		return name.Prom() == survey.StateLabel
	})

	mr := &surveyMetricsReporter{
		processEvents: processEventCh.Subscribe(msg.SubscriberName("processEvents")),
		retention:     retention,
		hostID:        ctxInfo.NodeMeta.HostID,
		promConnect:   ctxInfo.Prometheus,
		surveyInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: otel2.SurveyInfoMetricName,
			Help: "attributes associated to a given surveyed entity",
		}, append(labelNamesTargetInfo(kubeEnabled, dockerEnabled, extraMetadataLabels), survey.StateLabel)),
		extraMetadataLabels: extraMetadataLabels,
		kubeEnabled:         kubeEnabled,
		dockerEnabled:       dockerEnabled,
	}

	mr.promConnect.Register(cfg.Port, cfg.Path, mr.surveyInfo)

	return mr, nil
}

func (r *surveyMetricsReporter) reportMetrics(ctx context.Context) {
	go r.promConnect.StartHTTP(ctx)
	survey.Run(ctx, r.processEvents, r.retention, r.createSurveyInfo, r.deleteSurveyInfo)
}

func (r *surveyMetricsReporter) labelValues(service *svc.Attrs, state string) []string {
	values := []string{
		r.hostID,
		service.HostName,
		service.UID.Name,
		service.UID.Namespace,
		service.UID.Instance, // app instance ID
		service.Job(),
		service.SDKLanguage.String(),
		"beyla",
		"beyla",
		"linux",
	}

	if r.kubeEnabled {
		values = appendK8sLabelValuesService(values, service)
	}
	if r.dockerEnabled {
		values = appendDockerLabelValues(values, service)
	}

	for _, k := range r.extraMetadataLabels {
		values = append(values, service.Metadata[k])
	}

	return append(values, state)
}

func (r *surveyMetricsReporter) createSurveyInfo(service *svc.Attrs, state string) {
	r.surveyInfo.WithLabelValues(r.labelValues(service, state)...).Set(1)
}

func (r *surveyMetricsReporter) deleteSurveyInfo(service *svc.Attrs, state string) {
	r.surveyInfo.DeleteLabelValues(r.labelValues(service, state)...)
}
