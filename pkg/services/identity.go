package services

import (
	"fmt"

	"go.opentelemetry.io/obi/pkg/appolly/services"
)

const (
	ServiceName      = "service_name"
	ServiceNamespace = "service_namespace"
)

func init() {
	// OBI's inline metadata map already provides YAML parsing, schema generation
	// and reload validation. Beyla supplies the values at discovery time.
	services.AllowedAttributeNames[ServiceName] = struct{}{}
	services.AllowedAttributeNames[ServiceNamespace] = struct{}{}
}

func HasIdentityCriteria(criteria []services.Selector) bool {
	for _, rule := range criteria {
		for key := range rule.RangeMetadata() {
			if key == ServiceName || key == ServiceNamespace {
				return true
			}
		}
	}

	return false
}

// Ensures that the user didn't pass an empty service_name or service_namespace. We require
// that they explicitly pass in "*" to select ALL services or namespaces.
func ValidateIdentityCriteria(criteria []services.Selector) error {
	for i, rule := range criteria {
		for key, pattern := range rule.RangeMetadata() {
			if (key == ServiceName || key == ServiceNamespace) && !validIdentityPattern(pattern) {
				return fmt.Errorf("entry [%d] requires a nonempty %s pattern", i, key)
			}
		}
	}

	return nil
}

func validIdentityPattern(pattern services.StringMatcher) bool {
	switch p := pattern.(type) {
	case *services.GlobAttr:
		return p != nil && p.IsSet()
	case *services.RegexpAttr:
		return p != nil && p.IsSet()
	}

	return false
}
