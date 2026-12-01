// Package configrefresh applies discovery and trace sampling changes to a running Beyla without restarting
// it, either from its watched configuration file or from a parent process such as Alloy.
package configrefresh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	obiDiscover "go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"

	"github.com/grafana/beyla/v3/pkg/beyla"
)

// Refresher applies compatible configuration edits to the running application pipeline.
type Refresher struct {
	environment map[string]string
	startup     *beyla.Config
	updater     *obiDiscover.CriteriaUpdater
	setSampler  func(services.SamplerConfig)
}

// New returns a Refresher for a Beyla running cfg, which was loaded from files, or an error
// explaining why its application pipeline cannot refresh.
// It must be called before the pipeline starts, which modifies the process environment.
func New(cfg *beyla.Config, files []beyla.ConfigFile) (*Refresher, error) {
	if !cfg.InstrumentationEnabled() {
		return nil, errors.New("restart Beyla to apply configuration changes because application instrumentation was not enabled at startup")
	}

	r := &Refresher{environment: environment()}

	// Loading again keeps the reference configuration apart from the running one, which
	// the pipeline is free to modify.
	startup, err := r.Load(files)
	if err != nil {
		return nil, fmt.Errorf("reloading the startup configuration: %w", err)
	}

	r.startup = startup
	if cfg.Discovery.InstrumentAllLocal {
		selector := obiDiscover.NewDynamicSelector()
		selector.SetTraceSampler(cfg.Traces.SamplerConfig)
		cfg.SetLocalPIDSelector(selector)
		r.setSampler = selector.SetTraceSampler
	} else {
		r.updater = obiDiscover.NewCriteriaUpdater(startup.AsOBI())
	}
	return r, nil
}

func environment() map[string]string {
	variables := map[string]string{}
	for _, variable := range os.Environ() {
		if name, value, ok := strings.Cut(variable, "="); ok {
			variables[name] = value
		}
	}
	return variables
}

// Updater supplies the criteria updater for static discovery. Dynamic PID selection owns its sampler.
func (r *Refresher) Updater() *obiDiscover.CriteriaUpdater { return r.updater }

// Load loads a complete configuration from the layered files, with the environment that Beyla
// started with.
func (r *Refresher) Load(files []beyla.ConfigFile) (*beyla.Config, error) {
	return beyla.LoadRefreshConfig(files, r.environment)
}

// Apply sends compatible discovery and sampling changes to the running selector.
// cfg must not be modified afterwards.
func (r *Refresher) Apply(ctx context.Context, cfg *beyla.Config) error {
	if err := validateSamplerRatios(cfg); err != nil {
		return err
	}

	if changed := r.startup.ChangedSettings(cfg); len(changed) > 0 {
		return fmt.Errorf("restart Beyla to apply changes to %s",
			strings.Join(changed, ", "))
	}

	if r.setSampler != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.setSampler(cfg.Traces.SamplerConfig)
		return nil
	}
	return r.updater.Update(ctx, cfg.AsOBI())
}

func validateSamplerRatios(cfg *beyla.Config) error {
	if err := validateSamplerRatio(&cfg.Traces.SamplerConfig); err != nil {
		return fmt.Errorf("otel_traces_export.sampler: %w", err)
	}

	for i := range cfg.Discovery.Instrument {
		if err := validateSamplerRatio(cfg.Discovery.Instrument[i].SamplerConfig); err != nil {
			return fmt.Errorf("discovery.instrument[%d].sampler: %w", i, err)
		}
	}

	for i := range cfg.Discovery.Services {
		if err := validateSamplerRatio(cfg.Discovery.Services[i].SamplerConfig); err != nil {
			return fmt.Errorf("discovery.services[%d].sampler: %w", i, err)
		}
	}

	return nil
}

func validateSamplerRatio(sampler *services.SamplerConfig) error {
	if sampler == nil || (sampler.Name != services.SamplerTraceIDRatio && sampler.Name != services.SamplerParentBasedTraceIDRatio) {
		return nil
	}

	ratio, err := strconv.ParseFloat(sampler.Arg, 64)
	if err == nil && ratio >= 0 && ratio <= 1 {
		return nil
	}

	return fmt.Errorf("invalid arg %q for %s: expected a ratio between 0 and 1 inclusive", sampler.Arg, sampler.Name)
}

// Refresh loads a complete configuration from a single document and applies its discovery and
// sampling settings.
func (r *Refresher) Refresh(ctx context.Context, data []byte) error {
	cfg, err := r.Load([]beyla.ConfigFile{{Path: "refreshed configuration", Data: data}})
	if err != nil {
		return err
	}

	return r.Apply(ctx, cfg)
}
