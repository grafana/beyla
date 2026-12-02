package beyla

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/cmd/obi/configbridge"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	obisvc "go.opentelemetry.io/obi/pkg/appolly/services"
	obicfg "go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/obi"

	"github.com/grafana/beyla/v3/pkg/services"
)

func (c *Config) validateServiceIdentity() error {
	d := &c.Discovery
	for _, section := range []struct {
		name  string
		rules []obisvc.Selector
	}{
		{"instrument", discover.GlobsAsSelector(d.Instrument)},
		{"exclude_instrument", discover.GlobsAsSelector(d.ExcludeInstrument)},
		{"default_exclude_instrument", discover.GlobsAsSelector(d.DefaultExcludeInstrument)},
		{"services", discover.RegexAsSelector(d.Services)},
		{"exclude_services", discover.RegexAsSelector(d.ExcludeServices)},
		{"default_exclude_services", discover.RegexAsSelector(d.DefaultExcludeServices)},
	} {
		if err := services.ValidateIdentityCriteria(section.rules); err != nil {
			return fmt.Errorf("discovery.%s: %w", section.name, err)
		}
	}

	for i := range d.Survey {
		if services.HasIdentityCriteria([]obisvc.Selector{&d.Survey[i]}) {
			return fmt.Errorf("discovery.survey[%d]: service identity predicates require an instrumentation rule", i)
		}
	}

	if services.HasIdentityCriteria(discover.GlobsAsSelector(c.Injector.Instrument)) ||
		services.HasIdentityCriteria(discover.GlobsAsSelector(c.Injector.ExcludeInstrument)) {
		return errors.New("injector: service identity predicates require a discovery instrumentation rule")
	}

	for i, logs := range c.EBPF.LogEnricher.Services {
		if services.HasIdentityCriteria(discover.GlobsAsSelector(logs.Service)) {
			return fmt.Errorf("ebpf.log_enricher.services[%d]: service identity predicates require an instrumentation rule", i)
		}
	}

	return nil
}

// RunConfigCommand adapts Beyla's process predicates for the shared config CLI.
func RunConfigCommand(args []string, stdout, stderr io.Writer) (bool, int) {
	if len(args) < 3 || args[0] != "config" {
		return configbridge.RunConfigCommand(args, stdout, stderr)
	}

	switch args[1] {
	case "validate":
		return runConfigFileCommand(args, stdout, stderr)
	case "migrate":
		var out bytes.Buffer
		handled, status := runConfigFileCommand(args, &out, stderr)
		data, err := translateIdentityRules(out.Bytes(), false)
		if err == nil {
			_, err = stdout.Write(data)
		}

		if err != nil {
			fmt.Fprintln(stderr, err)
			return handled, 1
		}
		return handled, status
	}

	return configbridge.RunConfigCommand(args, stdout, stderr)
}

func runConfigFileCommand(args []string, stdout, stderr io.Writer) (bool, int) {
	path := args[len(args)-1]
	data, err := os.ReadFile(path)
	if err != nil {
		// The shared CLI reports usage and path errors.
		return configbridge.RunConfigCommand(args, stdout, stderr)
	}

	expanded := obicfg.ReplaceEnv(data)
	mapped, err := configCommandInput(args[1], expanded)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return true, 1
	}

	if !bytes.Equal(expanded, mapped) {
		// The shared CLI expands the file it reads once more.
		data = obicfg.EscapeEnv(mapped)
	} else if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		return configbridge.RunConfigCommand(args, stdout, stderr)
	}

	// The shared CLI takes a path. Inputs such as /dev/stdin must also
	// be passed on after the first read.
	file, err := os.CreateTemp("", "beyla-config-*.yaml")
	if err == nil {
		defer os.Remove(file.Name())
		_, writeErr := file.Write(data)
		err = errors.Join(writeErr, file.Close())
	}

	if err != nil {
		fmt.Fprintln(stderr, err)
		return true, 1
	}

	args = slices.Clone(args)
	args[len(args)-1] = file.Name()

	return configbridge.RunConfigCommand(args, stdout, stderr)
}

func configCommandInput(command string, data []byte) ([]byte, error) {
	if command == "migrate" {
		// Migration can omit an empty metadata pattern, broadening the rule.
		var cfg obi.Config
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
		return data, FromOBI(&cfg).validateServiceIdentity()
	}

	mapped, err := translateIdentityRules(data, true)
	if err != nil {
		return nil, err
	}
	cfg, err := configbridge.LayerV2(nil, mapped)
	if configbridge.IsNotV2(err) {
		// Receiver configs contain capture rules only. The shared CLI validates their shape.
		return mapped, nil
	}
	if err != nil {
		return nil, err
	}
	return mapped, FromOBI(cfg).validateServiceIdentity()
}

type yamlMap = map[string]any

func mappingAt(m yamlMap, path ...string) yamlMap {
	for _, key := range path {
		m, _ = m[key].(yamlMap)
	}

	return m
}

func ensureMapping(dst yamlMap, path []string) (yamlMap, error) {
	for _, part := range path {
		if _, exists := dst[part]; !exists {
			dst[part] = yamlMap{}
		}

		dst = mappingAt(dst, part)
		if dst == nil {
			return nil, fmt.Errorf("match.%s must be a mapping", part)
		}
	}

	return dst, nil
}

// The config bridge carries extension predicates in its metadata map. Translate
// whole rules before layering so overrides and precedence follow the predicates.
func translateIdentityRules(data []byte, toBridge bool) ([]byte, error) {
	if !bytes.Contains(data, []byte("service_name")) { // Also prefixes service_namespace.
		return data, nil
	}

	var doc yamlMap
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	root := doc
	if ext := mappingAt(root, "extensions", "obi"); ext != nil {
		root = ext
	}

	if capture := mappingAt(root, "capture"); capture != nil {
		root = capture
	}

	rules, _ := root["rules"].([]any)
	changed := false
	for i, item := range rules {
		rule, _ := item.(yamlMap)
		moved, err := moveIdentityGlobs(mappingAt(rule, "match"), toBridge)
		if err != nil {
			return nil, fmt.Errorf("capture.rules[%d]: %w", i, err)
		}
		changed = changed || moved
	}

	if !changed {
		return data, nil
	}

	return yaml.Marshal(doc)
}

// moveIdentityGlobs moves service-identity predicates between two YAML representations so Beyla’s configuration
// can pass through OBI’s shared config bridge.
// The shared OBI config bridge does not natively understand Beyla’s service_name_glob process predicates.
// It can, however, carry extension predicates through its generic metadata map.

// Beyla therefore uses kubernetes.metadata_glob as a transport location.
// This does not mean the predicate becomes Kubernetes-only, it is a hack to make the predicate
// survive config parsing, layering, validation, and migration.
func moveIdentityGlobs(match yamlMap, toBridge bool) (bool, error) {
	srcPath, dstPath := []string{"process"}, []string{"kubernetes", "metadata_glob"}
	if !toBridge {
		srcPath, dstPath = dstPath, srcPath
	}

	src := mappingAt(match, srcPath...)
	moved := false

	for _, key := range []string{services.ServiceName, services.ServiceNamespace} {
		field := key + "_glob"
		from, to := field, key
		if !toBridge {
			from, to = to, from
		}

		value, ok := src[from]
		if !ok {
			continue
		}

		if !validIdentityGlobs(value) {
			return false, fmt.Errorf("match.process.%s requires a nonempty list of string globs", field)
		}

		dst, err := ensureMapping(match, dstPath)
		if err != nil {
			return false, err
		}

		if _, duplicate := dst[to]; duplicate {
			return false, fmt.Errorf("match defines %s twice", field)
		}

		dst[to] = value
		delete(src, from)
		moved = true
	}

	if moved { // Drop empty transport mappings from migrated YAML.
		for i := len(srcPath); i > 0 && len(mappingAt(match, srcPath[:i]...)) == 0; i-- {
			delete(mappingAt(match, srcPath[:i-1]...), srcPath[i-1])
		}
	}

	return moved, nil
}

func validIdentityGlobs(value any) bool {
	globs, ok := value.([]any)

	return ok && len(globs) != 0 && !slices.ContainsFunc(globs, func(v any) bool {
		s, _ := v.(string)
		return s == ""
	})
}
