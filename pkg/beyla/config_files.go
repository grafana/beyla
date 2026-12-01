package beyla

import (
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/caarlos0/env/v11"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/cmd/obi/configbridge"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	obicfg "go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/obi"

	"github.com/grafana/beyla/v3/pkg/config"
	servicesextra "github.com/grafana/beyla/v3/pkg/services"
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
	var v1Aliases v1RuntimeAliases
	var v1V2Aliases v1V2RuntimeAliases
	loadedV1, v2Docs, err := parseConfigFiles(files, getenv, cfg, &v1Aliases, &v1V2Aliases)
	if err != nil {
		return nil, false, err
	}

	if err := env.ParseWithOptions(cfg, env.Options{Environment: environment}); err != nil {
		return nil, false, fmt.Errorf("reading env vars: %w", err)
	}
	if err := parseAndApplyV1Aliases(cfg, &v1Aliases, &v1V2Aliases, environment, loadedV1, len(v2Docs) > 0); err != nil {
		return nil, false, err
	}
	actualV2Document := len(v2Docs) > 0
	v2Docs, err = appendComplexAliases(cfg, v2Docs, v1V2Aliases, loadedV1, actualV2Document)
	if err != nil {
		return nil, false, err
	}
	normalizeConfig(cfg)
	if len(v2Docs) == 0 {
		return cfg, false, nil
	}
	return layerConfigV2(cfg, v2Docs, loadedV1 || !actualV2Document, actualV2Document)
}

func parseConfigFiles(
	files []ConfigFile,
	getenv func(string) string,
	cfg *Config,
	v1Aliases *v1RuntimeAliases,
	v1V2Aliases *v1V2RuntimeAliases,
) (bool, [][]byte, error) {
	var v2Docs [][]byte
	loadedV1 := false
	for _, file := range files {
		// Each config version keeps its own syntax for environment variable substitutions.
		v2Data := obicfg.ReplaceEnv(file.Data)
		isV2, err := configbridge.IsV2(v2Data)
		if err != nil {
			return false, nil, fmt.Errorf("%s: %w", file.Path, err)
		}
		if isV2 {
			v2Docs = append(v2Docs, v2Data)
			continue
		}
		if len(v2Docs) > 0 {
			return false, nil, fmt.Errorf("%s: a config v1 file can't follow a config v2 file", file.Path)
		}
		if err := yaml.Unmarshal(config.ReplaceEnvFrom(file.Data, getenv), cfg); err != nil {
			return false, nil, fmt.Errorf("%s: parsing YAML configuration: %w", file.Path, err)
		}
		if err := yaml.Unmarshal(config.ReplaceEnvFrom(file.Data, getenv), v1Aliases); err != nil {
			return false, nil, fmt.Errorf("%s: parsing Beyla v1 runtime aliases: %w", file.Path, err)
		}
		if err := yaml.Unmarshal(config.ReplaceEnvFrom(file.Data, getenv), v1V2Aliases); err != nil {
			return false, nil, fmt.Errorf("%s: parsing Beyla v1 OBI v2 runtime aliases: %w", file.Path, err)
		}
		loadedV1 = true
	}
	return loadedV1, v2Docs, nil
}

func parseAndApplyV1Aliases(
	cfg *Config,
	v1Aliases *v1RuntimeAliases,
	v1V2Aliases *v1V2RuntimeAliases,
	environment map[string]string,
	loadedV1 bool,
	hasV2Document bool,
) error {
	// Alias environment variables belong to the v1 configuration layer. A standalone
	// v2 document with no preceding v1 file ignores them, even if malformed.
	if loadedV1 || !hasV2Document {
		if err := env.ParseWithOptions(v1Aliases, env.Options{Environment: environment}); err != nil {
			return fmt.Errorf("reading Beyla v1 runtime alias env vars: %w", err)
		}
		if err := env.ParseWithOptions(v1V2Aliases, env.Options{Environment: environment}); err != nil {
			return fmt.Errorf("reading Beyla v1 OBI v2 runtime alias env vars: %w", err)
		}
		if err := v1Aliases.validate(); err != nil {
			return err
		}
		v1Aliases.applyToConfig(cfg)
	}
	return nil
}

func appendComplexAliases(
	cfg *Config,
	v2Docs [][]byte,
	aliases v1V2RuntimeAliases,
	loadedV1 bool,
	actualV2Document bool,
) ([][]byte, error) {
	if (!loadedV1 && actualV2Document) || !aliases.needsV2Runtime() {
		return v2Docs, nil
	}
	if aliases.Discovery.Rules != nil && cfg.hasLegacyDiscoverySelection() {
		return nil, fmt.Errorf("discovery.rules selects the OBI v2 rule mode and cannot be combined with legacy discovery selectors (discovery.instrument/services/exclude, BEYLA_OPEN_PORT, BEYLA_AUTO_TARGET_EXE, BEYLA_TARGET_PID, or executable_name)")
	}
	if aliases.EBPF.LogEnricher.Match != nil && len(cfg.EBPF.LogEnricher.Services) > 0 {
		return nil, fmt.Errorf("ebpf.log_enricher.match cannot be combined with legacy ebpf.log_enricher.services")
	}
	aliasDoc, err := aliases.v2Document()
	if err != nil {
		return nil, fmt.Errorf("serializing Beyla v1 OBI v2 runtime aliases: %w", err)
	}
	// A later explicit OBI v2 document has higher precedence than v1 input.
	return append([][]byte{aliasDoc}, v2Docs...), nil
}

func layerConfigV2(cfg *Config, v2Docs [][]byte, useV1Base, isV2 bool) (*Config, bool, error) {
	// Without v1 files, the v2 documents keep the config v2 defaults instead of
	// the Beyla v1 defaults.
	var base *obi.Config
	if useV1Base {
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
	return layered, isV2, nil
}

// hasLegacyDiscoverySelection reports user-configured v1 selection inputs that
// cannot be losslessly merged with an explicit v2 capture.rules sequence.
func (c *Config) hasLegacyDiscoverySelection() bool {
	return hasConfiguredDiscoverySelectors(&c.Discovery) || c.hasLegacyTargetSelectors()
}

func hasConfiguredDiscoverySelectors(d *servicesextra.BeylaDiscoveryConfig) bool {
	defaults := DefaultConfig().Discovery
	return len(d.Services) > 0 || len(d.ExcludeServices) > 0 ||
		len(d.Instrument) > 0 || len(d.ExcludeInstrument) > 0 || len(d.Survey) > 0 ||
		d.InstrumentAllLocal || !reflect.DeepEqual(d.DefaultExcludeServices, defaults.DefaultExcludeServices) ||
		!reflect.DeepEqual(d.DefaultExcludeInstrument, defaults.DefaultExcludeInstrument)
}

func (c *Config) hasLegacyTargetSelectors() bool {
	return c.Exec.IsSet() || c.AutoTargetExe.IsSet() || c.AutoTargetLanguage.IsSet() ||
		c.TargetPIDs.Len() > 0 || c.Port.Len() > 0
}
