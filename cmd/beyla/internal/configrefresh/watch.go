package configrefresh

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/grafana/beyla/v3/pkg/beyla"
)

const configWatchInterval = time.Second

// Watch refreshes the discovery and trace sampling settings of an initialized application pipeline when
// any configuration file changes from the contents loaded at startup. Then, it reloads all the files.
// Mirrors .obi-src/cmd/obi/internal/configwatch, which watches a single Config v2 file.
func Watch(ctx context.Context, initial []beyla.ConfigFile, r *Refresher) {
	ticker := time.NewTicker(configWatchInterval)
	defer ticker.Stop()
	watchConfigFiles(ctx, initial, r.Load, r.Apply, slog.With("component", "config.Watcher"), ticker.C)
}

// Reading the paths on every poll also handles atomic file replacements and ConfigMap symlinks.
// nolint:cyclop // kept as OBI's watchConfigFile, so both can evolve together
func watchConfigFiles(ctx context.Context, previous []beyla.ConfigFile, load func([]beyla.ConfigFile) (*beyla.Config, error), refresh func(context.Context, *beyla.Config) error, log *slog.Logger, ticks <-chan time.Time) {
	paths := make([]string, 0, len(previous))
	for _, file := range previous {
		paths = append(paths, file.Path)
	}
	lastRead := previous
	var readError string
	var loaded *loadedContents
	var rejected []beyla.ConfigFile
	var refreshError string
	for {
		data, err := readConfigFiles(paths)
		switch {
		case err != nil:
			if readError != err.Error() {
				log.Error("can't read configuration for refresh; continuing with the running configuration", "paths", paths, "error", err)
				readError = err.Error()
			}
		default:
			readError = ""
			unchangedSinceLastRead := beyla.SameConfigFiles(lastRead, data)
			lastRead = data
			if beyla.SameConfigFiles(previous, data) {
				loaded = nil
				rejected = nil
				refreshError = ""
				break
			}

			// A poll can land in the middle of an in-place write, so contents apply
			// only once two consecutive polls read them unchanged.
			if !unchangedSinceLastRead {
				break
			}

			if loaded == nil || !beyla.SameConfigFiles(loaded.data, data) {
				cfg, err := load(data)
				loaded = &loadedContents{data: data, cfg: cfg, err: err}
			}
			if err := refreshConfig(ctx, loaded, refresh); err != nil {
				if ctx.Err() != nil {
					return
				}
				if !beyla.SameConfigFiles(rejected, data) || refreshError != err.Error() {
					log.Error("can't refresh configuration; continuing with the running configuration and retrying", "paths", paths, "error", err)
					rejected = data
					refreshError = err.Error()
				}
			} else {
				previous = data
				loaded = nil
				rejected = nil
				refreshError = ""
				log.Info("discovery and trace sampling configuration refreshed", "paths", paths)
			}
		}
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}
		}
	}
}

// loadedContents keeps the result of loading one version of the files. Retrying the same
// contents reuses it, so validation and its warnings run once per change. The loader reads
// the environment snapshot taken at startup, so identical contents always load the same way.
type loadedContents struct {
	data []beyla.ConfigFile
	cfg  *beyla.Config
	err  error
}

func refreshConfig(ctx context.Context, loaded *loadedContents, refresh func(context.Context, *beyla.Config) error) error {
	if loaded.err != nil {
		return loaded.err
	}
	return refresh(ctx, loaded.cfg)
}

// readConfigFiles reads all the files, so a change in any of them reloads the whole configuration.
func readConfigFiles(paths []string) ([]beyla.ConfigFile, error) {
	files := make([]beyla.ConfigFile, 0, len(paths))
	var errs []error
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		files = append(files, beyla.ConfigFile{Path: path, Data: data})
	}
	return files, errors.Join(errs...)
}
