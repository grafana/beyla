// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata // import "go.opentelemetry.io/obi/pkg/metadata"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func otelNodeFetcher(clusterKind NodeFeatures, detector resource.Detector, retainClusterName bool) fetcher {
	log := slog.With("component", "meta.NodeMeta.otelNodeFetcher",
		"detector", fmt.Sprintf("%T", detector)[1:])

	return func(ctx context.Context) (NodeMeta, error) {
		// Bound metadata queries so unavailable endpoints cannot delay startup.
		ctx, cancel := context.WithTimeout(ctx, connectionTimeout)
		defer cancel()
		// running asynchronously to avoid that any connection issue blocks the main goroutine
		resCh := make(chan *resource.Resource, 1)
		go func() {
			for {
				select {
				case <-ctx.Done():
					// timeout! exit
					return
				default:
					// keep going
				}
				res, err := detector.Detect(ctx)
				if errors.Is(err, resource.ErrPartialResource) {
					// retry until timeout
					continue
				}
				// none of the other errors from the detector are retriable, so we just log them.
				if err != nil {
					log.Debug("can't detect resource metadata", "error", err)
				}
				resCh <- res
				return
			}
		}()

		var resource *resource.Resource
		select {
		case resource = <-resCh:
			if resource == nil || resource.Len() == 0 {
				return NodeMeta{}, nil
			}
		case <-ctx.Done():
			log.Warn("timed out waiting for resource metadata")
			return NodeMeta{}, nil
		}

		log.Info("detected resource metadata")
		attrs := resource.Iter()
		store := NodeMeta{Features: clusterKind, Metadata: make([]Entry, 0, attrs.Len())}
		for attrs.Next() {
			at := attrs.Attribute()
			switch at.Key {
			case semconv.HostIDKey:
				store.HostID = at.Value.Emit()
				if clusterKind.Has(ClusterGCP) {
					store.GCEInstanceID = store.HostID
				}
				if clusterKind.Has(ClusterAzureVM) {
					store.AzureInstanceID = store.HostID
				}
				continue
			case semconv.K8SClusterNameKey:
				if retainClusterName {
					store.KubernetesClusterName = at.Value.AsString()
				}
			case semconv.AWSECSClusterARNKey:
				store.Cluster = at.Value.AsString()
			case semconv.CloudRegionKey:
				store.Region = at.Value.AsString()
			}
			store.Metadata = append(store.Metadata,
				Entry{Key: attr.Name(at.Key), Value: at.Value.Emit()})
		}
		log.Debug("resource metadata", "metadata", fmt.Sprintf("%+v", store))
		return store, nil
	}
}
