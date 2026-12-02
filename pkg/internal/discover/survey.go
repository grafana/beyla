package discover

import (
	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"

	"github.com/grafana/beyla/v3/pkg/beyla"
	servicesextra "github.com/grafana/beyla/v3/pkg/services"
)

func SurveyCriteriaMatcherProvider(
	cfg *beyla.Config,
	input *msg.Queue[[]obiDiscover.Event[obiDiscover.ProcessAttrs]],
	output *msg.Queue[[]obiDiscover.Event[obiDiscover.ProcessMatch]],
) swarm.InstanceFunc {
	rules := ruleSet{
		include: surveyCriteria(cfg),
		exclude: obiDiscover.ExcludingCriteria(cfg.AsOBI()),
	}
	return criteriaMatcherProvider(rules, input, output, nil)
}

func surveyCriteria(cfg *beyla.Config) []services.Selector {
	survey := cfg.Discovery.Survey
	globs := make(services.GlobDefinitionCriteria, len(survey))

	for i := range survey {
		globs[i] = survey[i].GlobAttributes
		// Socket activity can also be the only selection criterion.
		if survey[i].SocketApps.Enabled && !globs[i].Path.IsSet() {
			globs[i].Path = services.NewGlob("*")
		}
	}

	criteria := obiDiscover.NormalizeGlobCriteria(globs)
	for i := range criteria {
		// Keep the survey extension on the selectors carried in ProcessMatch,
		// including matches inherited from a parent process.
		criteria[i] = &servicesextra.SurveySelector{
			GlobAttributes: globs[i], SocketApps: survey[i].SocketApps,
		}
	}

	return criteria
}
