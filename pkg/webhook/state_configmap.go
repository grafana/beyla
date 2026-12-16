package webhook

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/pipe/global"

	"github.com/grafana/beyla/v3/pkg/beyla"
	servicesextra "github.com/grafana/beyla/v3/pkg/services"
	"github.com/grafana/beyla/v3/pkg/webhook/configmap"
)

const (
	stateConfigMapNameSuffix = "-injector-state"

	daemonSetOwnerKind       = "DaemonSet"
	daemonSetOwnerAPIVersion = "apps/v1"

	// ownPodLookupTimeout bounds how long Init waits for the kubelet to publish
	// this pod's container status before giving up. The container ID we match on
	// is written to status.containerStatuses asynchronously after the container
	// starts, so a freshly-started Beyla (the container's own entrypoint) can
	// race ahead of it; polling lets the status converge instead of crashing.
	ownPodLookupTimeout      = 90 * time.Second
	ownPodLookupPollInterval = time.Second

	stateConfigMapLabelSelector = "app.kubernetes.io/managed-by=beyla,app.kubernetes.io/component=injector-state"
)

// overridable for testing
var saNamespacePath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// StateConfigMapWriter creates/updates a per-node ConfigMap holding the SDK
// injection criteria and the deployments matched for restart. The ConfigMap is
// owned by the Beyla DaemonSet so it is garbage-collected when Beyla is
// uninstalled from the cluster. ConfigMaps of Nodes removed from the cluster
// are deleted by CleanupOrphans.
type StateConfigMapWriter struct {
	logger     *slog.Logger
	kubeClient kubernetes.Interface
	ownPod     *corev1.Pod
	owner      *metav1.OwnerReference
}

func NewStateConfigMapWriter(ctxInfo *global.ContextInfo, ownPod *corev1.Pod) (*StateConfigMapWriter, error) {
	logger := slog.Default().With("component", "webhook.StateConfigMapWriter")
	kubeClient, err := ctxInfo.K8sInformer.KubeClient()
	if err != nil {
		return nil, fmt.Errorf("can't get kubernetes client: %w", err)
	}

	return &StateConfigMapWriter{
		logger:     logger,
		kubeClient: kubeClient,
		ownPod:     ownPod,
	}, nil
}

func (w *StateConfigMapWriter) Init(_ context.Context) error {
	w.owner = w.findDaemonSetOwner()
	if w.owner == nil {
		// SDK injection mode requires Beyla to run as a DaemonSet: the state
		// ConfigMaps are named after it and owned by it.
		return fmt.Errorf("pod %s/%s is not owned by a DaemonSet", w.ownPod.Namespace, w.ownPod.Name)
	}
	return nil
}

// Write upserts the ConfigMap. The instrumentation criteria comes from the
// Beyla configuration verbatim; eligible is the locally-matched set of
// deployments collected during the initial sync.
func (w *StateConfigMapWriter) Write(
	ctx context.Context,
	config *configmap.InjectConfig,
	eligible []*configmap.EligibleDeployment,
) error {
	configYAML, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("marshal criteria: %w", err)
	}
	eligibleYAML, err := yaml.Marshal(eligible)
	if err != nil {
		return fmt.Errorf("marshal eligible deployments: %w", err)
	}

	name := stateConfigMapName(w.owner.Name, w.ownPod.Spec.NodeName)

	desired := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			Namespace:       w.ownPod.Namespace,
			OwnerReferences: []metav1.OwnerReference{*w.owner},
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "beyla",
				"app.kubernetes.io/component":  "injector-state",
				configmap.SelectorAnnotation:   sanitizeDNS1123(w.ownPod.Spec.NodeName),
			},
			// Annotation (presence-only) is what the external injection
			// controller watches; without it the controller ignores the CM.
			Annotations: map[string]string{
				configmap.SelectorAnnotation: w.ownPod.Spec.NodeName,
			},
		},
		Data: map[string]string{
			configmap.KeyInstrumentation:    string(configYAML),
			configmap.KeyEligibleForRestart: string(eligibleYAML),
		},
	}

	cms := w.kubeClient.CoreV1().ConfigMaps(w.ownPod.Namespace)
	existing, err := cms.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("get ConfigMap %s/%s: %w", w.ownPod.Namespace, name, err)
		}
		if _, err := cms.Create(ctx, desired, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("create ConfigMap %s/%s: %w", w.ownPod.Namespace, name, err)
		}
		w.logger.Debug("created injector state ConfigMap",
			"name", name, "namespace", w.ownPod.Namespace, "eligible", len(eligible))
		return nil
	}

	desired.ResourceVersion = existing.ResourceVersion
	if _, err := cms.Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update ConfigMap %s/%s: %w", w.ownPod.Namespace, name, err)
	}
	w.logger.Debug("updated injector state ConfigMap",
		"name", name, "namespace", w.ownPod.Namespace, "eligible", len(eligible))
	return nil
}

// CleanupOrphans deletes the injector state ConfigMaps in this namespace whose
// Node no longer exists. The DaemonSet owner reference only garbage-collects
// them when Beyla is uninstalled, so without this a removed Node leaves its
// ConfigMap behind forever.
//
// To keep the API load linear in the number of nodes, the ConfigMaps are
// arranged in a ring sorted by node name and each Beyla pod only checks its
// successors: it walks forward from its own node, deleting the ConfigMaps of
// absent nodes, and stops at the first node with a ready Beyla pod, which is
// responsible for the rest of the ring. Existing nodes without a ready Beyla
// pod (e.g. after a nodeSelector or taint change, or a crash-looping pod) are
// skipped: their ConfigMap is kept, but it does not stop the walk.
func (w *StateConfigMapWriter) CleanupOrphans(ctx context.Context) error {
	siblings, err := w.siblingStateConfigMaps(ctx)
	if err != nil || len(siblings) == 0 {
		return err
	}
	// first successor of the own node in the ring
	ownNode := w.ownPod.Spec.NodeName
	start := sort.Search(len(siblings), func(i int) bool {
		return siblings[i].Annotations[configmap.SelectorAnnotation] > ownNode
	})

	nodes := w.kubeClient.CoreV1().Nodes()
	for i := range siblings {
		cm := siblings[(start+i)%len(siblings)]
		node := cm.Annotations[configmap.SelectorAnnotation]
		_, err := nodes.Get(ctx, node, metav1.GetOptions{})
		switch {
		case err == nil:
			ready, err := w.hasReadyBeylaPod(ctx, node)
			if err != nil {
				return err
			}
			if ready {
				return nil
			}
		case apierrors.IsNotFound(err):
			if err := w.deleteOrphan(ctx, cm); err != nil {
				return err
			}
		default:
			return fmt.Errorf("get Node %s: %w", node, err)
		}
	}
	return nil
}

// hasReadyBeylaPod reports whether a ready pod of this Beyla DaemonSet runs on
// the given node, so it will take care of cleaning up its own successors.
func (w *StateConfigMapWriter) hasReadyBeylaPod(ctx context.Context, node string) (bool, error) {
	ns := w.ownPod.Namespace
	pods, err := w.kubeClient.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + node,
	})
	if err != nil {
		return false, fmt.Errorf("list Beyla pods on Node %s: %w", node, err)
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Spec.NodeName == node && pod.DeletionTimestamp == nil &&
			isOwnedBy(pod, w.owner.UID) && isPodReady(pod) {
			return true, nil
		}
	}
	return false, nil
}

func isOwnedBy(pod *corev1.Pod, uid types.UID) bool {
	for i := range pod.OwnerReferences {
		if pod.OwnerReferences[i].UID == uid {
			return true
		}
	}
	return false
}

func isPodReady(pod *corev1.Pod) bool {
	for i := range pod.Status.Conditions {
		if c := &pod.Status.Conditions[i]; c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// siblingStateConfigMaps returns the state ConfigMaps that Beyla pods on other
// nodes wrote, sorted by node name. It assumes a single Beyla DaemonSet per
// namespace, so the ConfigMaps are not filtered by owner.
func (w *StateConfigMapWriter) siblingStateConfigMaps(ctx context.Context) ([]*corev1.ConfigMap, error) {
	ns := w.ownPod.Namespace
	list, err := w.kubeClient.CoreV1().ConfigMaps(ns).List(ctx,
		metav1.ListOptions{LabelSelector: stateConfigMapLabelSelector})
	if err != nil {
		return nil, fmt.Errorf("list injector state ConfigMaps in %s: %w", ns, err)
	}
	siblings := make([]*corev1.ConfigMap, 0, len(list.Items))
	for i := range list.Items {
		cm := &list.Items[i]
		node := cm.Annotations[configmap.SelectorAnnotation]
		if node == "" || node == w.ownPod.Spec.NodeName {
			continue
		}
		siblings = append(siblings, cm)
	}
	sort.Slice(siblings, func(i, j int) bool {
		return siblings[i].Annotations[configmap.SelectorAnnotation] <
			siblings[j].Annotations[configmap.SelectorAnnotation]
	})
	return siblings, nil
}

func (w *StateConfigMapWriter) deleteOrphan(ctx context.Context, cm *corev1.ConfigMap) error {
	// Preconditions avoid deleting a ConfigMap that a pod on a re-joined
	// Node with the same name has rewritten since we listed it.
	uid, rv := cm.UID, cm.ResourceVersion
	err := w.kubeClient.CoreV1().ConfigMaps(cm.Namespace).Delete(ctx, cm.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv},
	})
	switch {
	case err == nil:
		w.logger.Info("deleted injector state ConfigMap of absent Node", "name", cm.Name,
			"namespace", cm.Namespace, "node", cm.Annotations[configmap.SelectorAnnotation])
	case apierrors.IsNotFound(err), apierrors.IsConflict(err):
		// already deleted by another pod, or rewritten in the meantime
	default:
		return fmt.Errorf("delete ConfigMap %s/%s: %w", cm.Namespace, cm.Name, err)
	}
	return nil
}

// findDaemonSetOwner fetches this pod and returns an OwnerReference pointing at
// the parent DaemonSet, or nil if the pod has no DaemonSet owner.
func (w *StateConfigMapWriter) findDaemonSetOwner() *metav1.OwnerReference {
	w.logger.Debug("finding owners of own pod", "pod", w.ownPod.Name)
	for i := range w.ownPod.OwnerReferences {
		ref := &w.ownPod.OwnerReferences[i]
		if ref.Kind != daemonSetOwnerKind {
			continue
		}
		controller := true
		blockOwnerDeletion := false
		w.logger.Debug("found owning Daemonset", "owner", ref.Name)
		return &metav1.OwnerReference{
			APIVersion:         daemonSetOwnerAPIVersion,
			Kind:               daemonSetOwnerKind,
			Name:               ref.Name,
			UID:                ref.UID,
			Controller:         &controller,
			BlockOwnerDeletion: &blockOwnerDeletion,
		}
	}
	return nil
}

// buildInjectConfig constructs an InjectConfig from the Beyla injector configuration.
// Each selector becomes one Rule whose Config.Env carries all SDK configuration as
// env vars, derived from Beyla as the single source of truth.
func buildInjectConfig(cfg *beyla.Config, endpoint, protocol string) configmap.InjectConfig {
	var env configmap.EnvVars

	// OTLP destination
	env = append(env, corev1.EnvVar{Name: "OTEL_EXPORTER_OTLP_ENDPOINT", Value: endpoint})
	env = append(env, corev1.EnvVar{Name: "OTEL_EXPORTER_OTLP_PROTOCOL", Value: protocol})

	// Signal exporters
	env = append(env,
		corev1.EnvVar{Name: "OTEL_TRACES_EXPORTER", Value: otlpOrNone(cfg.Injector.ExportedSignals.TracesEnabled())},
		corev1.EnvVar{Name: "OTEL_METRICS_EXPORTER", Value: otlpOrNone(cfg.Injector.ExportedSignals.MetricsEnabled())},
		corev1.EnvVar{Name: "OTEL_LOGS_EXPORTER", Value: otlpOrNone(cfg.Injector.ExportedSignals.LogsEnabled())},
	)

	// Propagators
	if len(cfg.Injector.Propagators) > 0 {
		env = append(env, corev1.EnvVar{Name: "OTEL_PROPAGATORS", Value: strings.Join(cfg.Injector.Propagators, ",")})
	}

	// Sampler
	if cfg.Injector.DefaultSampler != nil {
		if cfg.Injector.DefaultSampler.Name != "" {
			env = append(env, corev1.EnvVar{Name: "OTEL_TRACES_SAMPLER", Value: string(cfg.Injector.DefaultSampler.Name)})
		}
		if cfg.Injector.DefaultSampler.Arg != "" {
			env = append(env, corev1.EnvVar{Name: "OTEL_TRACES_SAMPLER_ARG", Value: cfg.Injector.DefaultSampler.Arg})
		}
	}

	// Static resource attributes
	if len(cfg.Injector.Resources.Attributes) > 0 {
		keys := make([]string, 0, len(cfg.Injector.Resources.Attributes))
		for k := range cfg.Injector.Resources.Attributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		attrs := make([]string, 0, len(keys))
		for _, k := range keys {
			attrs = append(attrs, fmt.Sprintf("%s=%s", k, cfg.Injector.Resources.Attributes[k]))
		}
		env = append(env, corev1.EnvVar{Name: "OTEL_INJECTOR_RESOURCE_ATTRIBUTES", Value: strings.Join(attrs, ",")})
	}

	// nil (not an empty slice) when there are no selectors, so the marshalled
	// config omits rules entirely rather than emitting an empty list.
	var rules []configmap.Rule
	// Exclusions are emitted first as skip rules. Rules are evaluated in order
	// (first match wins), so a skip rule ahead of the install rules carves the
	// excluded workloads out — e.g. "instrument all except serviceA". Skip rules
	// carry no env; the injector only needs to know not to instrument.
	for i := range cfg.Injector.ExcludeInstrument {
		glob := &cfg.Injector.ExcludeInstrument[i]
		sel := selectorFromGlob(glob)
		if sel == nil {
			continue
		}
		rules = append(rules, configmap.Rule{
			Selector: *sel,
			Config:   configmap.RuleConfig{Mode: configmap.ModeSkip},
		})
	}
	for i := range cfg.Injector.Instrument {
		glob := &cfg.Injector.Instrument[i]
		sel := selectorFromGlob(glob)
		if sel == nil {
			continue
		}
		rules = append(rules, configmap.Rule{
			Selector: *sel,
			Config:   configmap.RuleConfig{Env: env},
		})
	}

	return configmap.InjectConfig{
		ImageVersion: cfg.Injector.ImageVersion,
		Rules:        rules,
		BPFConfig: configmap.BPFConfig{
			SpanMetrics: cfg.AsOBI().SpanMetricsEnabledForTraces(),
			Rules:       rulesFromDiscoveryInstrument(&cfg.Discovery),
		},
	}
}

func ruleFromDefinition(a *services.GlobAttributes, mode configmap.Mode) *configmap.Rule {
	sel := selectorFromGlob(a)

	if sel == nil || sel.IsEmpty() {
		return nil
	}

	return &configmap.Rule{
		Selector: *sel,
		Config:   configmap.RuleConfig{Mode: mode},
	}
}

func rulesFromDiscoveryInstrument(d *servicesextra.BeylaDiscoveryConfig) []configmap.Rule {
	var rules []configmap.Rule

	exc := make(services.GlobDefinitionCriteria, 0, len(d.DefaultExcludeInstrument)+len(d.ExcludeInstrument))
	exc = append(exc, d.DefaultExcludeInstrument...)
	exc = append(exc, d.ExcludeInstrument...)

	for i := range exc {
		if rule := ruleFromDefinition(&exc[i], configmap.ModeSkip); rule != nil {
			rules = append(rules, *rule)
		}
	}

	for i := range d.Instrument {
		if rule := ruleFromDefinition(&d.Instrument[i], configmap.ModeInstall); rule != nil {
			rules = append(rules, *rule)
		}
	}

	return rules
}

func otlpOrNone(enabled bool) string {
	if enabled {
		return "otlp"
	}
	return "none"
}

func stateConfigMapName(daemonSetName, nodeName string) string {
	return daemonSetName + stateConfigMapNameSuffix + "-" + sanitizeDNS1123(nodeName)
}

var dns1123InvalidRE = regexp.MustCompile(`[^a-z0-9-]+`)

// sanitizeDNS1123 lowercases and substitutes invalid runes so the result is a
// valid DNS-1123 label fragment. Long node names are truncated so the final
// ConfigMap name fits within the 253-char DNS-1123 subdomain limit with margin.
func sanitizeDNS1123(s string) string {
	if s == "" {
		return "unknown"
	}
	s = strings.ToLower(s)
	s = dns1123InvalidRE.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "unknown"
	}
	const maxLen = 63
	if len(s) > maxLen {
		s = strings.TrimRight(s[:maxLen], "-")
	}
	return s
}
