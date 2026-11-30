package discover

import (
	"maps"
	"slices"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"

	beylasvc "github.com/grafana/beyla/v3/pkg/services"
)

// The code here converts logical service-identity rules into concrete PID-based
// rules that OBI’s dynamic PID discovery engine can evaluate. It's sort of an
// alternative implementation of the matcher, so that we can support matching by
// service name and namespace. The issue is that the service name and namespace
// can be determined much later after process discovery, e.g. metadata acquired
// by Kubernetes, Cloud or Docker providers.

// file identifies the process lifetime and executable that supplied this identity.
type processIdentity struct {
	name, namespace string
	file            *exec.FileInfo
}

type identityPredicate struct{ name, namespace services.StringMatcher }

func predicateFor(rule services.Selector) (p identityPredicate) {
	for key, pattern := range rule.RangeMetadata() {
		switch key {
		case beylasvc.ServiceName:
			p.name = pattern
		case beylasvc.ServiceNamespace:
			p.namespace = pattern
		}
	}

	return p
}

func (p identityPredicate) matches(id processIdentity) bool {
	return (p.name == nil || id.name != "" && p.name.MatchString(id.name)) &&
		(p.namespace == nil || id.namespace != "" && p.namespace.MatchString(id.namespace))
}

type ruleSet struct {
	include, exclude []services.Selector
}

func (s ruleSet) usesIdentity() bool {
	return beylasvc.HasIdentityCriteria(s.include) || beylasvc.HasIdentityCriteria(s.exclude)
}

func (s ruleSet) resolve(ids map[app.PID]processIdentity) ruleSet {
	// The order is independent of process arrival and map iteration.
	pids := slices.Sorted(maps.Keys(ids))
	return ruleSet{resolveIdentityRules(s.include, pids, ids), resolveIdentityRules(s.exclude, pids, ids)}
}

// A separate immutable selector for each PID keeps confirmed port and inherited
// matches stable when another process joins the same rule.
func resolveIdentityRules(rules []services.Selector, pids []app.PID, ids map[app.PID]processIdentity) []services.Selector {
	if !beylasvc.HasIdentityCriteria(rules) {
		return rules
	}

	var resolved []services.Selector
	for _, rule := range rules {
		p := predicateFor(rule)
		if p == (identityPredicate{}) {
			resolved = append(resolved, rule)
			continue
		}

		// Decides which known process matches the current identity rule.
		targets, restricted := rule.GetPIDs()
		for _, pid := range pids {
			if (restricted && !slices.Contains(targets, pid)) || !p.matches(ids[pid]) {
				continue
			}

			// We remove the "identity" fields to allow the OBI regular matcher to
			// continue working, otherwise these are unknown fields and they will be
			// looked at in the metadata fields and then not found.
			switch original := rule.(type) {
			case *services.GlobAttributes:
				match := *original
				match.PIDs = []uint32{uint32(pid)}
				match.Metadata = withoutIdentity(match.Metadata)
				resolved = append(resolved, &match)
			case *services.RegexSelector:
				match := *original
				match.PIDs = []uint32{uint32(pid)}
				match.Metadata = withoutIdentity(match.Metadata)
				resolved = append(resolved, &match)
			}
		}
	}

	return resolved
}

func withoutIdentity[M ~map[string]V, V any](metadata M) M {
	out := maps.Clone(metadata)
	delete(out, beylasvc.ServiceName)
	delete(out, beylasvc.ServiceNamespace)
	return out
}
