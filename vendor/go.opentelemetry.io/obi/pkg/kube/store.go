// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube // import "go.opentelemetry.io/obi/pkg/kube"

import (
	"bytes"
	"iter"
	"log/slog"
	gomaps "maps"
	"slices"
	"strings"
	"sync"
	"text/template"
	"time"

	"k8s.io/apimachinery/pkg/labels"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	"go.opentelemetry.io/obi/pkg/internal/kube"
	"go.opentelemetry.io/obi/pkg/internal/otelenv"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
)

func storelog() *slog.Logger {
	return slog.With("component", "kube.Store")
}

const (
	serviceNameKey      = "service.name"
	serviceNamespaceKey = "service.namespace"
)

type otelServiceNamePair struct {
	Name         string
	Namespace    string
	K8SNamespace string
}

type qualifiedName struct {
	name      string
	namespace string
	kind      string
}

func qName(om *informer.ObjectMeta) qualifiedName {
	return qualifiedName{name: om.Name, namespace: om.Namespace, kind: om.Kind}
}

// keepsIP reports whether current keeps an IP that other also reports. A finished Pod still reports its IP,
// which the CNI may already have given to a running Pod.
func keepsIP(current, other *informer.ObjectMeta) bool {
	return qName(current) != qName(other) &&
		current.Pod != nil && !current.Pod.Finished &&
		other.Pod != nil && other.Pod.Finished
}

// Deprecated: MetaSourceLabels allow overriding some metadata from kubernetes labels,
// Left for backwards-compatibility.
type MetaSourceLabels struct {
	ServiceName      string `yaml:"service_name" env:"OTEL_EBPF_KUBE_META_SOURCE_LABEL_SERVICE_NAME"`
	ServiceNamespace string `yaml:"service_namespace" env:"OTEL_EBPF_KUBE_META_SOURCE_LABEL_SERVICE_NAMESPACE"`
}

type ResourceLabels map[string][]string

const (
	ResourceAttributesPrefix   = "resource.opentelemetry.io/"
	ServiceNameAnnotation      = ResourceAttributesPrefix + serviceNameKey
	ServiceNamespaceAnnotation = ResourceAttributesPrefix + serviceNamespaceKey

	EnvResourceAttributes = "OTEL_RESOURCE_ATTRIBUTES"
	EnvServiceName        = "OTEL_SERVICE_NAME"
	EnvServiceNamespace   = "OTEL_SERVICE_NAMESPACE"
)

var DefaultResourceLabels = ResourceLabels{
	// If a user sets useLabelsForResourceAttributes: false in its OTEL operator config, is the task of the
	// OTEL operator to provide empty values for this.
	// app.kubernetes.io/instance has higher precedence than app.kubernetes.io/name per the OTel spec:
	// https://opentelemetry.io/docs/specs/semconv/non-normative/k8s-attributes/#how-servicename-should-be-calculated
	"service.name":      []string{"app.kubernetes.io/instance", "app.kubernetes.io/name"},
	"service.namespace": []string{"app.kubernetes.io/part-of"},
	"service.version":   []string{"app.kubernetes.io/version"},
}

// Store aggregates Kubernetes information from multiple sources:
// - the informer that keep an indexed copy of the existing pods and replicasets.
// - the inspected container.Info objects, indexed either by container ID and PID namespace
// - a cache of decorated PodInfo that would avoid reconstructing them on each trace decoration
type Store struct {
	log           *slog.Logger
	access        sync.RWMutex
	processAccess sync.Mutex

	metadataNotifier meta.Notifier

	containerIDs maps.Map2[string, app.PID, *container.Info]

	// stores container info by PID. It is only required for
	// deleting entries in namespaces and podsByContainer when DeleteProcess is called
	containerByPID map[app.PID]*container.Info

	// a single namespace will point to any container inside the pod
	// but we don't care which one
	namespaces maps.Map2[uint32, app.PID, *container.Info]

	// container ID to pod matcher
	podsByContainer map[string]*kube.CachedObjMeta
	// first key: pod owner ID, second key: container ID
	containersByOwner maps.Map2[string, string, *informer.ContainerInfo]

	// ip to generic IP info (Node, Service, *including* Pods)
	objectMetaByIP map[string]*kube.CachedObjMeta
	// used to track the changed/removed IPs of a given object
	// and remove them from objectMetaByIP on update or deletion
	objectMetaByQName map[qualifiedName]*kube.CachedObjMeta
	// todo: can be probably removed as objectMetaByIP already caches the service name/namespace
	otelServiceInfoByIP map[string]otelServiceNamePair

	// Instead of subscribing to the informer directly, the rest of components
	// will subscribe to this store, to make sure that any "new object" notification
	// they receive is already present in the store
	meta.BaseNotifier

	resourceLabels ResourceLabels

	// A go template that, if set, is used to create the service name
	serviceNameTemplate *template.Template

	cacheSynced bool
	metrics     imetrics.Reporter
}

func NewStore(
	kubeMetadata meta.Notifier,
	resourceLabels ResourceLabels,
	serviceNameTemplate *template.Template,
	internalMetrics imetrics.Reporter,
) *Store {
	log := storelog()

	store := &Store{
		log:                 log,
		containerIDs:        maps.Map2[string, app.PID, *container.Info]{},
		namespaces:          maps.Map2[uint32, app.PID, *container.Info]{},
		podsByContainer:     map[string]*kube.CachedObjMeta{},
		containerByPID:      map[app.PID]*container.Info{},
		objectMetaByIP:      map[string]*kube.CachedObjMeta{},
		objectMetaByQName:   map[qualifiedName]*kube.CachedObjMeta{},
		containersByOwner:   maps.Map2[string, string, *informer.ContainerInfo]{},
		otelServiceInfoByIP: map[string]otelServiceNamePair{},
		metadataNotifier:    kubeMetadata,
		BaseNotifier:        meta.NewBaseNotifier(log),
		resourceLabels:      resourceLabels,
		serviceNameTemplate: serviceNameTemplate,
		metrics:             internalMetrics,
	}
	kubeMetadata.Subscribe(store)
	return store
}

func (s *Store) ID() string { return "unique-metadata-observer" }

// cacheResourceMetadata extracts the resource attribute from different standard OTEL sources, in order of preference:
// 1. Resource attributes set via OTEL_RESOURCE_ATTRIBUTES and OTEL_SERVICE_NAME* environment variables
// 2. Resource attributes set via annotations (with the resource.opentelemetry.io/ prefix)
// 3. Resource attributes set via labels (e.g. app.kubernetes.io/name)
func (s *Store) cacheResourceMetadata(meta *informer.ObjectMeta) *kube.CachedObjMeta {
	// store metadata from labels, if set
	com := kube.CachedObjMeta{
		Meta:             meta,
		OTELResourceMeta: map[attr.Name]string{},
	}
	if len(meta.Labels) > 0 {
		for propertyName, labels := range s.resourceLabels {
			for _, label := range labels {
				if val := meta.Labels[label]; val != "" {
					com.OTELResourceMeta[attr.Name(propertyName)] = val
					break
				}
			}
		}
	}
	// override with metadata from annotations
	for labelName, labelValue := range meta.Annotations {
		if !strings.HasPrefix(labelName, ResourceAttributesPrefix) {
			continue
		}
		propertyName := labelName[len(ResourceAttributesPrefix):]
		com.OTELResourceMeta[attr.Name(propertyName)] = labelValue
	}
	// override with metadata from OTEL_RESOURCE_ATTRIBUTES, OTEL_SERVICE_NAME and OTEL_SERVICE_NAMESPACE
	for _, cnt := range meta.GetPod().GetContainers() {
		if len(cnt.Env) == 0 {
			continue
		}
		otelenv.ParseKeyValues(cnt.Env[EnvResourceAttributes], func(k, v string) {
			if v != "" && !strings.HasPrefix(v, "$") {
				com.OTELResourceMeta[attr.Name(k)] = otelenv.DecodeValue(v)
			}
		})
		if val := cnt.Env[EnvServiceName]; val != "" && !strings.HasPrefix(val, "$") {
			com.OTELResourceMeta[serviceNameKey] = val
		}
		if val := cnt.Env[EnvServiceNamespace]; val != "" && !strings.HasPrefix(val, "$") {
			com.OTELResourceMeta[serviceNamespaceKey] = val
		}
	}

	return &com
}

// On is invoked by the informer when a new Kube object is created, updated or deleted.
// It will forward the notification to all the Store subscribers
func (s *Store) On(event *informer.Event) error {
	if event == nil {
		return nil
	}

	defer s.Notify(event)

	if event.Type == informer.EventType_SYNC_FINISHED {
		s.cacheSynced = true
		return nil
	}

	if event.Resource == nil {
		return nil
	}

	// During cache startup, it is expected that the informer receives metadata from old events,
	// so we don't measure lag until all the cache has been synced
	if s.cacheSynced {
		lag := time.Since(time.Unix(event.Resource.StatusTimeEpoch, 0))
		s.metrics.InformerLag(lag.Seconds())
	}
	switch event.Type {
	case informer.EventType_CREATED:
		s.addObjectMeta(event.Resource)
	case informer.EventType_UPDATED:
		s.updateObjectMeta(event.Resource)
	case informer.EventType_DELETED:
		s.deleteObjectMeta(event.Resource)
	}
	return nil
}

// InfoForPID is an injectable dependency for system-independent testing
var InfoForPID = container.InfoForPID

func (s *Store) AddProcess(pid app.PID) {
	s.processAccess.Lock()
	defer s.processAccess.Unlock()
	ifp, err := InfoForPID(pid)
	if err != nil {
		s.log.Debug("failing to get container information", "pid", pid, "error", err)
		return
	}

	s.log.Debug("Adding containerID for process", "pid", pid, "containerID", ifp.ContainerID, "pidNs", ifp.PIDNamespace)

	s.access.Lock()
	defer s.access.Unlock()
	if previous, ok := s.containerByPID[pid]; ok {
		s.namespaces.Delete(previous.PIDNamespace, pid)
		s.containerIDs.Delete(previous.ContainerID, pid)
	}
	s.namespaces.Put(ifp.PIDNamespace, pid, &ifp)
	s.containerIDs.Put(ifp.ContainerID, pid, &ifp)
	s.containerByPID[pid] = &ifp
}

func (s *Store) DeleteProcess(pid app.PID) {
	s.processAccess.Lock()
	defer s.processAccess.Unlock()
	s.access.Lock()
	defer s.access.Unlock()
	info, ok := s.containerByPID[pid]
	if !ok {
		return
	}
	delete(s.containerByPID, pid)
	s.namespaces.Delete(info.PIDNamespace, pid)
	s.containerIDs.Delete(info.ContainerID, pid)
}

func (s *Store) addObjectMeta(meta *informer.ObjectMeta) {
	s.access.Lock()
	defer s.access.Unlock()

	s.unlockedAddObjectMeta(meta)
}

func (s *Store) updateObjectMeta(meta *informer.ObjectMeta) {
	s.access.Lock()
	defer s.access.Unlock()

	// atomically remove the previously stored version of the updated object
	// then re-adding it
	// this will avoid to leak some IPs and containers that exist in the
	// stored snapshot but not in the updated snapshot
	if previousObject, ok := s.objectMetaByQName[qName(meta)]; ok {
		s.unlockedDeleteObjectMeta(previousObject.Meta)
	}
	s.unlockedAddObjectMeta(meta)
}

// it's important to make sure that any element added here is removed when
// calling unlockedDeleteObjectMeta with the same ObjectMeta
func (s *Store) unlockedAddObjectMeta(meta *informer.ObjectMeta) {
	cmeta := s.cacheResourceMetadata(meta)
	qn := qName(meta)
	s.objectMetaByQName[qn] = cmeta

	for _, ip := range meta.Ips {
		if current, ok := s.objectMetaByIP[ip]; ok && keepsIP(current.Meta, meta) {
			continue
		}
		s.objectMetaByIP[ip] = cmeta
	}

	s.otelServiceInfoByIP = map[string]otelServiceNamePair{}

	if meta.Pod != nil {
		oID := fetchOwnerID(meta)
		s.log.Debug("adding pod to store",
			"ips", meta.Ips, "pod", meta.Name, "namespace", meta.Namespace, "containers", meta.Pod.Containers)
		for _, c := range meta.Pod.Containers {
			s.podsByContainer[c.Id] = cmeta
			// TODO: make sure we can handle when the containerIDs is set after this function is triggered
			infos, ok := s.containerIDs[c.Id]
			if ok {
				for pid, info := range infos {
					s.namespaces.Put(info.PIDNamespace, pid, info)
				}
			}
			s.containersByOwner.Put(oID, c.Id, c)
		}
	}
}

func (s *Store) deleteObjectMeta(meta *informer.ObjectMeta) {
	s.access.Lock()
	defer s.access.Unlock()
	// clean up the IP to service cache, we have to clean everything since
	// Otel variables on specific pods can change the outcome.
	s.otelServiceInfoByIP = map[string]otelServiceNamePair{}

	// cleanup both the objectMeta information from the received event
	// as well as from any previous snapshot in the system whose IPs and/or
	// containers could have been removed in the last snapshot

	if previousObject, ok := s.objectMetaByQName[qName(meta)]; ok {
		s.unlockedDeleteObjectMeta(previousObject.Meta)
	}
	s.unlockedDeleteObjectMeta(meta)
}

func (s *Store) unlockedDeleteObjectMeta(meta *informer.ObjectMeta) {
	delete(s.objectMetaByQName, qName(meta))
	for _, ip := range meta.Ips {
		// the IP may belong to another object by now, e.g. a Pod that reused the IP of a finished one
		if current, ok := s.objectMetaByIP[ip]; ok && qName(current.Meta) == qName(meta) {
			delete(s.objectMetaByIP, ip)
		}
	}
	if meta.Pod != nil {
		oID := fetchOwnerID(meta)
		s.log.Debug("deleting pod from store",
			"ips", meta.Ips, "pod", meta.Name, "namespace", meta.Namespace, "containers", meta.Pod.Containers)
		for _, c := range meta.Pod.Containers {
			infos, ok := s.containerIDs[c.Id]
			if ok {
				s.containerIDs.DeleteAll(c.Id)
				for _, info := range infos {
					s.namespaces.DeleteAll(info.PIDNamespace)
					// delete all needs to be done only once, we could alternatively delete one by one pid
					break
				}
			}
			delete(s.podsByContainer, c.Id)
			s.containersByOwner.Delete(oID, c.Id)
		}
	}
}

func fetchOwnerID(meta *informer.ObjectMeta) string {
	ownerName := meta.Name
	if owner := kube.TopOwner(meta.Pod); owner != nil {
		ownerName = owner.Name
	}
	oID := ownerID(meta.Namespace, ownerName)
	return oID
}

func (s *Store) PodByContainerID(cid string) *kube.CachedObjMeta {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.podsByContainer[cid]
}

func (s *Store) PodContainerByContainerID(cid string) (*kube.CachedObjMeta, string) {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.podContainerByInfo(&container.Info{ContainerID: cid})
}

// PodContainerByPIDNs returns the pod metadata and container name for the
// process identified by Linux PID namespace pidns and host-visible PID
// hostPID.
//
// When multiple containers share a PID namespace (e.g. pods with hostPID=true
// all collapse onto the host's init_pid_ns inode), the host-visible PID is
// used to disambiguate. If the exact PID is not found but all entries in the
// namespace belong to the same container, the result is unambiguous and
// returned. When container IDs differ and the PID can't be matched, nil is
// returned to avoid silently misattributing spans to the wrong pod.
// Second return value: container Name.
func (s *Store) PodContainerByPIDNs(pidns uint32, hostPID app.PID) (*kube.CachedObjMeta, string) {
	s.access.RLock()
	defer s.access.RUnlock()
	infos, ok := s.namespaces[pidns]
	if !ok {
		return nil, ""
	}
	// Prefer exact match by host PID. This is the only way to correctly
	// disambiguate when a PID namespace is shared across multiple containers.
	if hostPID != 0 {
		if info, ok := infos[hostPID]; ok {
			return s.podContainerByInfo(info)
		}
	}
	// Fallback: only safe when every registered PID in this namespace points
	// to the same container (i.e. the namespace is not actually shared).
	var pick *container.Info
	for _, info := range infos {
		if pick == nil {
			pick = info
			continue
		}
		if info.ContainerID != pick.ContainerID {
			s.log.Debug("cannot disambiguate shared PID namespace without matching host PID; skipping k8s decoration",
				"pidNs", pidns, "lookupHostPID", hostPID, "processes", len(infos))
			return nil, ""
		}
	}
	if pick == nil {
		return nil, ""
	}
	return s.podContainerByInfo(pick)
}

func (s *Store) podContainerByInfo(info *container.Info) (*kube.CachedObjMeta, string) {
	om, ok := s.podsByContainer[info.ContainerID]
	if !ok {
		return nil, ""
	}
	containerName := ""
	oID := fetchOwnerID(om.Meta)
	if containerInfo, ok := s.containersByOwner.Get(oID, info.ContainerID); ok {
		containerName = containerInfo.Name
	}
	return om, containerName
}

func (s *Store) ObjectMetaByIP(ip string) *kube.CachedObjMeta {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.objectMetaByIP[ip]
}

func (s *Store) ServiceNameNamespaceForMetadata(om *informer.ObjectMeta, containerName string) (string, string) {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.serviceNameNamespaceOwnerID(om, containerName)
}

// function implemented to provide consistent service metadata naming across multiple
// OTEL implementations: OTEL operator and OBI
// https://github.com/grafana/k8s-monitoring-helm/issues/942
func (s *Store) valueFromMetadata(om *informer.ObjectMeta, annotationName string, labelNames []string) string {
	// if this object meta is not a pod, we ignore the metadata
	if om.Pod == nil {
		return ""
	}
	if val, ok := om.Annotations[annotationName]; ok {
		return val
	}
	for _, key := range labelNames {
		if val, ok := om.Labels[key]; ok {
			return val
		}
	}
	return ""
}

// ServiceNameNamespaceForIP returns the service name and namespace for a given IP address
// This means that, for a given Pod, we will not return the Pod Name, but the Pod Owner Name
func (s *Store) ServiceNameNamespaceForIP(ip string) (string, string, string) {
	s.access.RLock()
	if serviceInfo, ok := s.otelServiceInfoByIP[ip]; ok {
		s.access.RUnlock()
		s.log.Debug("service by IP cache hit",
			"ip", ip,
			"service_name", serviceInfo.Name,
			"service_namespace", serviceInfo.Namespace,
			"k8s_namespace", serviceInfo.K8SNamespace,
		)
		return serviceInfo.Name, serviceInfo.Namespace, serviceInfo.K8SNamespace
	}
	s.access.RUnlock()

	s.access.Lock()
	defer s.access.Unlock()

	name, namespace, k8sNamespace := "", "", ""
	if om, ok := s.objectMetaByIP[ip]; ok {
		s.log.Debug("resolving service by IP",
			"ip", ip,
			"kind", om.Meta.Kind,
			"name", om.Meta.Name,
			"namespace", om.Meta.Namespace,
		)
		name, namespace = s.serviceNameNamespaceOwnerID(om.Meta, "")
		k8sNamespace = om.Meta.Namespace
	}

	s.otelServiceInfoByIP[ip] = otelServiceNamePair{Name: name, Namespace: namespace, K8SNamespace: k8sNamespace}

	return name, namespace, k8sNamespace
}

// serviceNameNamespaceOwnerID takes service name and namespace from diverse sources according to the
// OTEL specification: https://github.com/open-telemetry/opentelemetry-operator/blob/main/README.md
// 1. Resource attributes set via OTEL_RESOURCE_ATTRIBUTES and OTEL_SERVICE_NAME environment variables
// 2. Resource attributes set via annotations (with the resource.opentelemetry.io/ prefix)
// 3. Resource attributes set via labels (e.g. app.kubernetes.io/name)
// 4. Resource attributes calculated from the owner's metadata (e.g. k8s.deployment.name) or pod's metadata (e.g. k8s.pod.name)
func (s *Store) serviceNameNamespaceOwnerID(om *informer.ObjectMeta, containerName string) (string, string) {
	// ownerName can be the top Owner name, or om.Name in case it's a pod without owner
	serviceName := om.Name
	serviceNamespace := om.Namespace
	podMeta := s.serviceMetadata(om)
	containers := s.containersFor(om, podMeta)
	// OTEL_SERVICE_NAME and OTEL_SERVICE_NAMESPACE variables take precedence over user-configured annotations
	// and labels
	if envName, ok := s.serviceNameFromEnv(containers, containerName); ok {
		serviceName = envName
	} else if s.serviceNameTemplate != nil {
		// defining a serviceNameTemplate disables the resolution via annotation + label (this can be implemented in the template)
		var serviceNameBuffer bytes.Buffer
		ctx := struct {
			Meta          *informer.ObjectMeta
			ContainerName string
		}{
			Meta:          om,
			ContainerName: containerName,
		}
		err := s.serviceNameTemplate.Execute(&serviceNameBuffer, ctx)

		if err != nil {
			s.log.Error("error executing service name template", "error", err)
		} else {
			parts := strings.Split(serviceNameBuffer.String(), "\n")

			if len(parts) > 0 {
				// take only first line, and trim
				serviceName = strings.TrimSpace(parts[0])
			}
		}

	} else if nameFromMeta := s.valueFromMetadata(podMeta,
		ServiceNameAnnotation,
		s.resourceLabels["service.name"],
	); nameFromMeta != "" {
		serviceName = nameFromMeta
	} else if own := kube.TopOwner(om.Pod); own != nil {
		serviceName = own.Name
	}
	if envName, ok := s.serviceNamespaceFromEnv(containers, containerName); ok {
		serviceNamespace = envName
	} else if nsFromMeta := s.valueFromMetadata(podMeta,
		ServiceNamespaceAnnotation,
		s.resourceLabels["service.namespace"],
	); nsFromMeta != "" {
		serviceNamespace = nsFromMeta
	}

	s.log.Debug("resolved service name/namespace",
		"kind", om.Kind,
		"name", om.Name,
		"namespace", om.Namespace,
		"container", containerName,
		"service_name", serviceName,
		"service_namespace", serviceNamespace,
	)

	return serviceName, serviceNamespace
}

func (s *Store) nameFromResourceAttrs(variable string, c *informer.ContainerInfo) (string, bool) {
	if resourceVars, ok := c.Env[meta.EnvResourceAttrs]; ok {
		allVars := map[string]string{}
		collect := func(k string, v string) {
			allVars[k] = v
		}
		otelenv.ParseKeyValues(resourceVars, collect)
		if result, ok := allVars[variable]; ok {
			return result, true
		}
	}

	return "", false
}

func isValidServiceName(name string) bool {
	return name != "" && !strings.HasPrefix(name, "$(")
}

func (s *Store) containersFor(om, podMeta *informer.ObjectMeta) iter.Seq[*informer.ContainerInfo] {
	if om.Pod == nil && len(om.Selector) == 0 {
		return gomaps.Values(s.containersByOwner[ownerID(om.Namespace, om.Name)])
	}
	return slices.Values(podMeta.GetPod().GetContainers())
}

func (s *Store) serviceNameFromEnv(containers iter.Seq[*informer.ContainerInfo], containerName string) (string, bool) {
	// for eBPF application data, we know the container name.
	// However, when we only know the IP address (e.g. when we are checking the Peer address), we still
	// need to override the service name from the environment variables; otherwise service graph metrics
	// won't be consistent with the rest of application metrics.
	// If the container is empty and the pod has multiple containers, we will pickup the last matching
	// environment variable overriding the service name.
	// There is a known limitation with this approach: if a pod has multiple containers defining
	// OTEL_SERVICE_NAME with different values, we might get the wrong service name.
	// However, this looks as an edge case that shouldn't happen in practice.
	for c := range containers {
		if containerName == "" || c.Name == containerName {
			if serviceName, ok := c.Env[meta.EnvServiceName]; ok {
				return serviceName, isValidServiceName(serviceName)
			}
			if serviceName, ok := s.nameFromResourceAttrs(serviceNameKey, c); ok {
				return otelenv.DecodeValue(serviceName), isValidServiceName(serviceName)
			}
		}
	}
	return "", false
}

func (s *Store) serviceNamespaceFromEnv(containers iter.Seq[*informer.ContainerInfo], containerName string) (string, bool) {
	// when containerName is empty, we will follow the same assumption as serviceNameFromEnv
	for c := range containers {
		if containerName == "" || c.Name == containerName {
			if namespace, ok := s.nameFromResourceAttrs(serviceNamespaceKey, c); ok {
				return otelenv.DecodeValue(namespace), isValidServiceName(namespace)
			}
		}
	}
	return "", false
}

func ownerID(namespace, name string) string {
	return namespace + "." + name
}

// WorkloadOwner identifies a Kubernetes workload for pod IP lookup.
type WorkloadOwner struct {
	Namespace string
	Kind      string
	Name      string
}

// PodIPsForWorkloads returns pod IPs for each requested workload in a single metadata scan.
// Workloads with no matching pod IPs are omitted from the result.
func (s *Store) PodIPsForWorkloads(owners []WorkloadOwner) map[WorkloadOwner][]string {
	if len(owners) == 0 {
		return nil
	}

	wanted := make(map[WorkloadOwner]struct{}, len(owners))
	for _, o := range owners {
		wanted[o] = struct{}{}
	}

	s.access.RLock()
	defer s.access.RUnlock()

	seen := map[WorkloadOwner]map[string]struct{}{}
	out := map[WorkloadOwner][]string{}
	addIP := func(owner WorkloadOwner, ip string) {
		ipSeen := seen[owner]
		if ipSeen == nil {
			ipSeen = map[string]struct{}{}
			seen[owner] = ipSeen
		}
		if _, ok := ipSeen[ip]; ok {
			return
		}
		ipSeen[ip] = struct{}{}
		out[owner] = append(out[owner], ip)
	}

	for _, cmeta := range s.objectMetaByQName {
		meta := cmeta.Meta
		if meta == nil || meta.Pod == nil {
			continue
		}
		podOwner := WorkloadOwner{Namespace: meta.Namespace, Kind: "Pod", Name: meta.Name}
		if _, ok := wanted[podOwner]; ok {
			for _, ip := range meta.Ips {
				addIP(podOwner, ip)
			}
		}
		for _, owner := range meta.Pod.Owners {
			key := WorkloadOwner{Namespace: meta.Namespace, Kind: owner.Kind, Name: owner.Name}
			if _, ok := wanted[key]; !ok {
				continue
			}
			for _, ip := range meta.Ips {
				addIP(key, ip)
			}
		}
	}
	return out
}

func (s *Store) serviceMetadata(om *informer.ObjectMeta) *informer.ObjectMeta {
	if om == nil || om.Pod != nil {
		return om
	}
	if pod := s.podMetadataForObject(om); pod != nil {
		return pod
	}
	return om
}

func (s *Store) podMetadataForObject(om *informer.ObjectMeta) *informer.ObjectMeta {
	if len(om.Selector) > 0 {
		return s.selectedPodMeta(om)
	}
	return s.ownerPodMeta(om)
}

func (s *Store) selectedPodMeta(om *informer.ObjectMeta) *informer.ObjectMeta {
	selector := labels.SelectorFromValidatedSet(om.Selector)
	var fallback *informer.ObjectMeta

	for _, cmeta := range s.objectMetaByQName {
		pod := cmeta.Meta
		if pod == nil || pod.Pod == nil || pod.Namespace != om.Namespace {
			continue
		}
		if !selector.Matches(labels.Set(pod.Labels)) {
			continue
		}
		// Prefer a Pod whose environment overrides are available.
		if len(pod.Pod.Containers) > 0 {
			return pod
		}
		// Keep annotation and label metadata available while containers arrive.
		if fallback == nil {
			fallback = pod
		}
	}
	return fallback
}

// ownerPodMeta returns any pod metadata associated with the given non-pod object.
func (s *Store) ownerPodMeta(om *informer.ObjectMeta) *informer.ObjectMeta {
	if containers, ok := s.containersByOwner[ownerID(om.Namespace, om.Name)]; ok {
		for cid := range containers {
			if pod, ok := s.podsByContainer[cid]; ok && pod != nil {
				return pod.Meta
			}
		}
	}
	return nil
}

// Subscribe overrides BaseNotifier to send a "welcome message" to each new observer
// containing the whole metadata store
func (s *Store) Subscribe(observer meta.Observer) {
	s.access.RLock()
	defer s.access.RUnlock()
	s.BaseNotifier.Subscribe(observer)
	for _, pod := range s.podsByContainer {
		if err := observer.On(&informer.Event{Type: informer.EventType_CREATED, Resource: pod.Meta}); err != nil {
			s.log.Debug("observer failed sending Pod info. Unsubscribing it", "observer", observer.ID(), "error", err)
			s.Unsubscribe(observer)
			return
		}
	}
	// the IPInfos could contain IPInfo data from Pods already sent in the previous loop
	// is the subscriber the one that should decide whether to ignore such duplicates or
	// incomplete info
	for _, ips := range s.objectMetaByIP {
		if err := observer.On(&informer.Event{Type: informer.EventType_CREATED, Resource: ips.Meta}); err != nil {
			s.log.Debug("observer failed sending Object Meta. Unsubscribing it", "observer", observer.ID(), "error", err)
			s.Unsubscribe(observer)
			return
		}
	}
}
