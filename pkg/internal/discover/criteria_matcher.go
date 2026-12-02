package discover

import (
	"log/slog"
	"os"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

var namespaceFetcherFunc = ebpfcommon.FindNetworkNamespace
var hasHostPidAccess = ebpfcommon.HasHostPidAccess
var osPidFunc = os.Getpid

type ruleSet struct {
	include, exclude []services.Selector
}

// criteriaMatcherProvider applies the given include and exclude rules to process lifecycle events.
func criteriaMatcherProvider(
	rules ruleSet,
	input *msg.Queue[[]obiDiscover.Event[obiDiscover.ProcessAttrs]],
	output *msg.Queue[[]obiDiscover.Event[obiDiscover.ProcessMatch]],
	updates *services.CriteriaUpdates,
) swarm.InstanceFunc {
	beylaNamespace, _ := namespaceFetcherFunc(app.PID(osPidFunc()))
	m := &obiDiscover.Matcher{
		Log:              slog.With("component", "discover.CriteriaMatcher"),
		Criteria:         rules.include,
		ExcludeCriteria:  rules.exclude,
		ProcessHistory:   map[app.PID]obiDiscover.ProcessMatch{},
		Input:            input.Subscribe(),
		Output:           output,
		Namespace:        beylaNamespace,
		HasHostPidAccess: hasHostPidAccess(),
		CriteriaUpdates:  updates,
	}
	return swarm.DirectInstance(m.Run)
}
