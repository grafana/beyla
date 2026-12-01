package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	otelsdk "go.opentelemetry.io/otel/sdk"
	"gopkg.in/yaml.v3"

	_ "github.com/grafana/pyroscope-go/godeltaprof/http/pprof"

	"go.opentelemetry.io/obi/cmd/obi/configbridge"
	"go.opentelemetry.io/obi/pkg/obi"

	"github.com/grafana/beyla/v3/cmd/beyla/internal/configrefresh"
	"github.com/grafana/beyla/v3/pkg/beyla"
	"github.com/grafana/beyla/v3/pkg/buildinfo"
	"github.com/grafana/beyla/v3/pkg/components"
)

// config v2 is loaded through go.opentelemetry.io/obi/cmd/obi/configbridge,
// the module in scripts/obi-configbridge.
//
// The generated integration fixtures therefore carry OBI's v2 documents
// verbatim (modulo the OTEL_EBPF_* → BEYLA_* env renaming): appending
// v1-equivalent keys to them is no longer possible, since OBI's v2 document
// validator rejects unknown top-level fields.
const (
	configVersionV1 = "v1"
	configVersionV2 = "v2"
)

// nolint:cyclop
func main() {
	// `beyla config validate|migrate` is OBI's config command group. It reads OBI v1 files, so
	// it needs the same BEYLA_* to OTEL_EBPF_* environment mirroring as the regular config loader.
	if len(os.Args) > 1 && os.Args[1] == "config" {
		beyla.OverrideOBIGlobalConfig()
		if handled, code := configbridge.RunConfigCommand(os.Args[1:], os.Stdout, os.Stderr); handled {
			os.Exit(code)
		}
	}

	lvl := slog.LevelVar{}
	lvl.Set(slog.LevelInfo)
	// Bootstrap logger. The configured handler can only be installed once the
	// configuration (and with it log_format) has been read, but loading it may
	// itself fail, so log through a default text handler until then.
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: &lvl,
	})))

	if err := obi.CheckOSSupport(); err != nil {
		slog.Error("can't start Beyla", "error", err)
		os.Exit(-1)
	}

	var configPaths pathList
	flag.Var(&configPaths, "config", "path to a configuration file. Repeat it to layer several files: "+
		"each one overrides the properties of the previous ones. BEYLA_CONFIG_PATH files override them all")
	flag.Parse()

	// BEYLA_CONFIG_PATH holds a list of files, with the OS list separator (':' in Linux).
	for _, path := range filepath.SplitList(os.Getenv("BEYLA_CONFIG_PATH")) {
		if path != "" {
			configPaths = append(configPaths, path)
		}
	}

	config, configVersion, configFiles := loadConfig(configPaths)
	if err := config.Validate(); err != nil {
		slog.Error("wrong Beyla configuration", "error", err)
		os.Exit(-1)
	}

	if err := lvl.UnmarshalText([]byte(config.LogLevel)); err != nil {
		slog.Error("unknown log level specified, choices are [DEBUG, INFO, WARN, ERROR]", "error", err)
		os.Exit(-1)
	}

	setupLogHandler(config.LogFormat, &lvl)

	slog.Info("Grafana Beyla", "Version", buildinfo.Version, "Revision", buildinfo.Revision, "OpenTelemetry SDK Version", otelsdk.Version())
	slog.Info("configuration loaded", "version", configVersion)

	if err := obi.CheckOSCapabilities(config.AsOBI()); err != nil {
		if config.EnforceSysCaps {
			slog.Error("can't start Beyla", "error", err)
			os.Exit(-1)
		}

		slog.Warn("Required system capabilities not present, Beyla may malfunction", "error", err)
	}

	if config.ProfilePort != 0 {
		go func() {
			slog.Info("starting PProf HTTP listener", "port", config.ProfilePort)
			err := http.ListenAndServe(fmt.Sprintf(":%d", config.ProfilePort), nil)
			slog.Error("PProf HTTP listener stopped working", "error", err)
		}()
	}

	logConfig(config)

	// Adding shutdown hook for graceful stop.
	// We must register the hook before we launch the pipe build, otherwise we won't clean up if the
	// child process isn't found.
	ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	opts := startConfigRefresh(ctx, config, configFiles)
	if err := components.RunBeyla(ctx, config, opts...); err != nil {
		slog.Error("Beyla ran with errors", "error", err)
		os.Exit(-1)
	}

	if gc := os.Getenv("GOCOVERDIR"); gc != "" {
		slog.Info("Waiting 1s to collect coverage data...")
		time.Sleep(time.Second)
	}
}

// setupLogHandler installs the slog handler matching the configured
// log_format (BEYLA_LOG_FORMAT), replacing the bootstrap text handler.
// Mirrors .obi-src/cmd/obi/main.go.
func setupLogHandler(format obi.LogFormat, lvl *slog.LevelVar) {
	var handler slog.Handler
	switch obi.LogFormat(strings.ToLower(string(format))) {
	default:
		slog.Warn("unknown log format specified, defaulting to text", "format", format)
		fallthrough
	case obi.LogFormatText:
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})
	case obi.LogFormatJSON:
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})
	}
	slog.SetDefault(slog.New(handler))
}

func logConfig(config *beyla.Config) {
	if config.LogConfig == "" {
		return
	}
	var configString string
	configYaml, err := yaml.Marshal(config)
	if err != nil {
		slog.Warn("can't marshal configuration to YAML", "error", err)
		return
	}
	switch config.LogConfig {
	case obi.LogConfigOptionYAML:
		configString = string(configYaml)
	case obi.LogConfigOptionJSON:
		// instead of annotating the config with json tags, we unmarshal the YAML to a map[string]any, and marshal that map to
		var configMap map[string]any
		err = yaml.Unmarshal(configYaml, &configMap)
		if err != nil {
			slog.Warn("can't unmarshal yaml configuration to map", "error", err)
			break
		}
		configJSON, err := json.Marshal(configMap)
		if err != nil {
			slog.Warn("can't marshal configuration to JSON", "error", err)
			break
		}
		configString = string(configJSON)
	}
	if configString != "" {
		slog.Info("Running OpenTelemetry eBPF Instrumentation with configuration")
		fmt.Println(configString)
	}
}

// pathList is a flag that can be repeated.
type pathList []string

func (p *pathList) String() string {
	return strings.Join(*p, string(filepath.ListSeparator))
}

func (p *pathList) Set(path string) error {
	*p = append(*p, path)
	return nil
}

func loadConfig(paths []string) (*beyla.Config, string, []beyla.ConfigFile) {
	files := make([]beyla.ConfigFile, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			slog.Error("can't open "+path, "error", err)
			os.Exit(-1)
		}
		files = append(files, beyla.ConfigFile{Path: path, Data: data})
	}

	// It also mirrors BEYLA_* onto OTEL_EBPF_* before reading the environment.
	config, isV2, err := beyla.LoadConfigFiles(files)
	if err != nil {
		slog.Error("wrong configuration", "error", err)
		os.Exit(-1)
	}
	if isV2 {
		return config, configVersionV2, files
	}
	return config, configVersionV1, files
}

// startConfigRefresh lets discovery and trace sampling change without restarting Beyla through the
// control socket of a parent process such as Alloy or, without one, by watching the
// configuration files. It returns the options that connect the refreshes to the pipeline.
func startConfigRefresh(ctx context.Context, config *beyla.Config, files []beyla.ConfigFile) []components.Option {
	conn, err := configrefresh.ControlConn()
	if err != nil {
		slog.Error("can't open the configuration control socket", "error", err)
	}

	if conn == nil && len(files) == 0 {
		return nil
	}

	refresher, err := configrefresh.New(config, files)
	if err != nil {
		slog.Debug("configuration refresh disabled", "reason", err)
		if conn != nil {
			go configrefresh.Serve(ctx, conn, func(context.Context, []byte) error { return err })
		}
		return nil
	}

	if conn != nil {
		go configrefresh.Serve(ctx, conn, refresher.Refresh)
	} else {
		go configrefresh.Watch(ctx, files, refresher)
	}

	if updater := refresher.Updater(); updater != nil {
		return []components.Option{components.WithCriteriaUpdater(updater)}
	}
	return nil
}
