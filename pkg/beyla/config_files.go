package beyla

import (
	"fmt"
	"os"
	"slices"

	"github.com/caarlos0/env/v11"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/cmd/obi/configbridge"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	obicfg "go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/obi"

	"github.com/grafana/beyla/v3/pkg/config"
)

// ConfigFile is the contents of a configuration file. Path is only used to report errors.
type ConfigFile struct {
	Path string
	Data []byte
}

// SameConfigFiles reports whether a and b have the same paths and contents.
func SameConfigFiles(a, b []ConfigFile) bool {
	return slices.EqualFunc(a, b, func(x, y ConfigFile) bool {
		return x.Path == y.Path && string(x.Data) == string(y.Data)
	})
}

// LoadConfigFiles layers several configuration files, ordered from lower to higher priority.
// Each file can be either a Beyla config v1 file or an OBI config v2 document:
//  1. The Beyla v1 files are loaded over the default configuration. Each file only overrides
//     the properties that it defines. Then, environment variables override the result.
//  2. If there is any v2 document, the result of the previous step is converted to OBI and
//     exported to config v2, then the v2 documents are layered over it. As in OBI, environment
//     variables don't override the v2 documents. The Beyla-only properties, and the properties
//     that config v2 can't represent, keep the values from the previous step.
//
// A v1 file can't follow a v2 document, so the configuration is converted to config v2 only once.
// The returned boolean reports whether any file was a v2 document.
func LoadConfigFiles(files []ConfigFile) (*Config, bool, error) {
	OverrideOBIGlobalConfig()
	return loadConfigFiles(files, nil)
}

// loadConfigFiles reads the environment variables from environment, or from the process
// if it is nil. The config v2 substitutions always read them from the process, as in OBI.
func loadConfigFiles(files []ConfigFile, environment map[string]string) (*Config, bool, error) {
	getenv := os.Getenv
	if environment != nil {
		getenv = func(name string) string { return environment[name] }
	}

	cfg := DefaultConfig()
	loadedV1 := false
	var v2Docs [][]byte
	for _, file := range files {
		// Each config version keeps its own syntax for environment variable substitutions.
		v2Data, isV2, err := v2ConfigLayer(file.Data)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", file.Path, err)
		}
		if isV2 {
			v2Docs = append(v2Docs, v2Data)
			continue
		}
		if len(v2Docs) > 0 {
			return nil, false, fmt.Errorf("%s: a config v1 file can't follow a config v2 file", file.Path)
		}
		if err := yaml.Unmarshal(config.ReplaceEnvFrom(file.Data, getenv), cfg); err != nil {
			return nil, false, fmt.Errorf("%s: parsing YAML configuration: %w", file.Path, err)
		}
		loadedV1 = true
	}

	if err := env.ParseWithOptions(cfg, env.Options{Environment: environment}); err != nil {
		return nil, false, fmt.Errorf("reading env vars: %w", err)
	}
	normalizeConfig(cfg)
	if len(v2Docs) == 0 {
		return cfg, false, nil
	}

	// Without v1 files, the v2 documents keep the config v2 defaults instead of
	// the Beyla v1 defaults.
	var base *obi.Config
	if loadedV1 {
		base = cfg.AsOBI()
	}
	obiCfg, err := configbridge.LayerV2(base, v2Docs...)
	if err != nil {
		return nil, false, err
	}

	// The Beyla-only settings keep the values from the v1 files and the environment.
	// cfg is not used afterwards, so layered can share its maps and slices.
	layered := cfg
	overrideFromOBI(layered, obiCfg)
	var updater *discover.CriteriaUpdater
	if obiCfg.Enabled(obi.FeatureAppO11y) {
		updater = discover.NewCriteriaUpdater(obiCfg)
	}
	layered.SetV2Runtime(instrumentations.NewInstrumentationSelection(obiCfg.OTELMetrics.Instrumentations), updater)
	return layered, true, nil
}

func v2ConfigLayer(data []byte) ([]byte, bool, error) {
	data = obicfg.ReplaceEnv(data)
	isV2, err := configbridge.IsV2(data)

	if !isV2 || err != nil {
		return nil, isV2, err
	}

	data, err = translateIdentityRules(data, true)
	return data, true, err
}
