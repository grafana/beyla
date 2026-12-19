// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata // import "go.opentelemetry.io/obi/pkg/metadata"

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/contrib/detectors/autodetect"
	"go.opentelemetry.io/contrib/detectors/azure/azurevm"
	"go.opentelemetry.io/contrib/detectors/gcp"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	"go.opentelemetry.io/obi/pkg/kube"
)

func nslog() *slog.Logger {
	return slog.With("component", "meta.NodeMeta")
}

var connectionTimeout = 2 * time.Second

// some attributes from the node need to be filtered out, becausee ither
// - they are not common to all the services and is going to be specified for each service instance
// - they are explicitly added later in the exporters and we don't want duplications
// - they are already added by the K8s store client, and we don't want duplications
var filterAttrs = map[attr.Name]struct{}{
	attr.HostName:                {},
	attr.Name(semconv.OSTypeKey): {},
	attr.K8sClusterName:          {},
	attr.K8sNodeName:             {},
}

var azureVMAttrs = map[attribute.Key]struct{}{
	semconv.CloudProviderKey:   {},
	semconv.CloudPlatformKey:   {},
	semconv.HostIDKey:          {},
	semconv.CloudRegionKey:     {},
	semconv.CloudResourceIDKey: {},
	semconv.HostNameKey:        {},
	semconv.HostTypeKey:        {},
	semconv.OSTypeKey:          {},
	semconv.OSVersionKey:       {},
}

func azureVMAttributeFilter(kv attribute.KeyValue) bool {
	_, ok := azureVMAttrs[kv.Key]
	return ok
}

// host metadata is common to all the instrumented applications within a single
// physical node, cloud instance or local virtual machine.
// This information only needs to be retrieved once at startup, and will be
// directly added in the metrics and traces export, since it has no sense
// configuring an OBI instance to filter by attributes that are static for it.

// each fetcher implementation will return error only when retrying has sense.
// For example, we must not retry if a cloud API endpoint does not exist or it returns 4xx errors,
// because this would mean that OBI is not being executed in that cloud provider.
// But we can retry if the cloud API endpoint returns 5xx errors, as this would indicate
// a temporary unavailability in the Cloud Metadata service.
type fetcher func(ctx context.Context) (NodeMeta, error)

// NodeFeatures describes the node's running environment,
// including which clusters or runtimes it is running on
// (K8s, EC2, K8s + EC2, ECS + EC2, Azure, etc.).
type NodeFeatures maps.Bits

func (nf NodeFeatures) Has(o NodeFeatures) bool { return maps.Bits(nf).Has(maps.Bits(o)) }
func (nf NodeFeatures) Any(o NodeFeatures) bool { return maps.Bits(nf).Any(maps.Bits(o)) }

const (
	ClusterK8s NodeFeatures = 1 << iota
	ClusterAzureVM
	ClusterGCP
	ClusterEC2
	ClusterECS
)

type NodeMeta struct {
	Features NodeFeatures

	// HostID is a special attribute that needs to be frequently accessed
	// so it's stored separately from the rest of metadata entries
	HostID string

	// GCEInstanceID retains the detected VM identity independently of host.id overrides.
	GCEInstanceID string

	// EC2VPCID identifies the primary network interface's VPC for private DNS discovery.
	EC2VPCID string

	// AzureInstanceID retains the detected VM UUID independently of host.id overrides.
	AzureInstanceID string

	// KubernetesClusterName retains a cluster name from explicit shared-resource detection.
	KubernetesClusterName string

	// Cluster is the detected AWS ECS cluster ARN (aws.ecs.cluster.arn),
	// used as the default cluster for ECS service-name resolution.
	Cluster string

	// Region is the detected cloud.region value, also retained in Metadata.
	// It provides the default AWS region for ECS and Route53 lookups.
	Region string

	Metadata []Entry
}

type Entry struct {
	Key   attr.Name
	Value string
}

func NewNodeMeta(
	ctx context.Context,
	overrideHost string,
	kubeInformer *kube.MetadataProvider,
	retryCfg RetryConfig,
) NodeMeta {
	return NewNodeMetaWithDetectors(ctx, overrideHost, kubeInformer, nil, retryCfg)
}

// NewNodeMetaWithDetectors uses the selected resource detectors in list order.
// Nil selects the automatic detectors; an empty selection disables them.
func NewNodeMetaWithDetectors(
	ctx context.Context,
	overrideHost string,
	kubeInformer *kube.MetadataProvider,
	detectors ResourceDetectors,
	retryCfg RetryConfig,
) NodeMeta {
	// some fetchers will only retrieve the host name while others
	// will retrieve also host attributes that will be merged
	// in order of the priority below (the later the highest)
	fetchers := []fetcher{
		linuxLocalFetcher,
		kubeNodeFetcher(kubeInformer),
	}

	retainClusterName := detectors != nil
	if detectors == nil {
		detectors = defaultResourceDetectors
	}
	for _, detector := range detectors {
		switch detector {
		case ResourceDetectorAzureVM:
			fetchers = append(fetchers, otelNodeFetcher(ClusterAzureVM, azurevm.NewResourceDetector(
				azurevm.WithAttributeFilter(azureVMAttributeFilter),
			), retainClusterName))
		case ResourceDetectorGCP:
			fetchers = append(fetchers, otelNodeFetcher(ClusterGCP, gcp.NewDetector(), retainClusterName))
		case ResourceDetectorEC2:
			fetchers = append(fetchers, ec2NodeFetcher)
		case ResourceDetectorECS:
			fetchers = append(fetchers, ecsNodeFetcher)
		case "host":
			fetchers = append(fetchers, otelNodeFetcher(0, &hostResourceDetector{}, true))
		case "os.description":
			fetchers = append(fetchers, otelNodeFetcher(0, &kernelResourceDetector{}, true))
		default:
			if err := ValidateResourceDetector(string(detector)); err != nil {
				nslog().Warn("ignoring invalid resource detector", "detector", detector, "error", err)
				continue
			}
			// Construct one detector at a time: autodetect's composite does not
			// guarantee merge order, while fetchEntries preserves list order.
			instance, err := autodetect.Detector(autodetect.ID(detector))
			if err != nil {
				nslog().Warn("can't create resource detector", "detector", detector, "error", err)
				continue
			}
			fetchers = append(fetchers, otelNodeFetcher(0, &sharedResourceDetector{instance}, true))
		}
	}

	fetchers = append(fetchers, func(_ context.Context) (NodeMeta, error) {
		return NodeMeta{HostID: overrideHost}, nil
	})

	return fetchEntries(ctx, retryCfg, fetchers...)
}

func fetchEntries(
	ctx context.Context,
	retryCfg RetryConfig,
	fetchers ...fetcher,
) NodeMeta {
	log := nslog()
	wg := sync.WaitGroup{}
	// we run in parallel to avoid that timeouts/retries delay the startup too much
	// but we want to keep the priority of the fetchers, so later fetchers can override
	// some data from previous fetchers
	results := make([]NodeMeta, len(fetchers))
	for i, fetch := range fetchers {
		wg.Go(func() {
			nodeMeta := backoffFetch(ctx, retryCfg, fetch, log.With("fetcher", i))
			if nodeMeta.HostID != "" {
				log.Debug("fetched node metadata", "fetcher", i, "hostID", nodeMeta.HostID)
			}
			results[i] = nodeMeta
		})
	}
	wg.Wait()

	// Merge all results maintaining priority
	merged := NodeMeta{}
	for _, store := range results {
		merged.merge(store)
	}

	// for consistency, sort alphabetically by attribute
	slices.SortFunc(merged.Metadata, func(l, r Entry) int {
		return strings.Compare(string(l.Key), string(r.Key))
	})

	return merged
}

func backoffFetch(ctx context.Context, retryCfg RetryConfig, fetch fetcher, log *slog.Logger) NodeMeta {
	backoff := retryCfg.StartInterval
	start := time.Now()
	if retryCfg.Timeout > 0 {
		// bounds the attempts too: a hanging request would otherwise wait for the fetcher's own timeout
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, retryCfg.Timeout)
		defer cancel()
	}
	for {
		entries, err := fetch(ctx)
		if err == nil {
			return entries
		}
		// exponential backoff retry strategy
		if time.Since(start) > retryCfg.Timeout {
			log.Debug("timeout reached while looking for metadata. Giving up", "error", err)
			return NodeMeta{}
		}
		log.Debug("can't fetch metadata. Will retry", "retryAfter", backoff, "error", err)
		select {
		case <-time.After(backoff):
		// continue loop!
		case <-ctx.Done():
			log.Debug("context canceled. Exiting")
			return NodeMeta{}
		}
		backoff = min(backoff*2, retryCfg.MaxInterval)
	}
}

// merges the attributes. On collision, the src NodeMeta will overwrite
// the target NodeMeta
func (ns *NodeMeta) merge(src NodeMeta) {
	hostID := strings.TrimSpace(src.HostID)
	if hostID != "" {
		ns.HostID = hostID
	}
	if instanceID := strings.TrimSpace(src.GCEInstanceID); instanceID != "" {
		ns.GCEInstanceID = instanceID
	}

	if vpcID := strings.TrimSpace(src.EC2VPCID); vpcID != "" {
		ns.EC2VPCID = vpcID
	}
	if instanceID := strings.TrimSpace(src.AzureInstanceID); instanceID != "" {
		ns.AzureInstanceID = instanceID
	}
	if src.KubernetesClusterName != "" {
		ns.KubernetesClusterName = src.KubernetesClusterName
	}
	if cluster := strings.TrimSpace(src.Cluster); cluster != "" {
		ns.Cluster = cluster
	}
	if region := strings.TrimSpace(src.Region); region != "" {
		ns.Region = region
	}
	ns.Features |= src.Features
	keyPos := map[attr.Name]int{}
	for i, att := range ns.Metadata {
		keyPos[att.Key] = i
	}
	for _, entry := range src.Metadata {
		if _, ok := filterAttrs[entry.Key]; ok &&
			(entry.Key != attr.K8sClusterName || src.KubernetesClusterName == "") {
			continue
		}
		if pos, ok := keyPos[entry.Key]; ok {
			// Key is already in destination: overwrite
			ns.Metadata[pos] = entry
		} else {
			ns.Metadata = append(ns.Metadata, entry)
			// theoretically should not be necessary unless src has duplicate Keys
			keyPos[entry.Key] = len(ns.Metadata) - 1
		}
	}
}
