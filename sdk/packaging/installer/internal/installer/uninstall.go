package installer

import (
	"fmt"
	"os"
	"path/filepath"
)

func Uninstall(host Host, purge bool) error {
	if err := host.System.RequireRoot(); err != nil {
		return err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	if manifest.CurrentID == "" {
		return fmt.Errorf("not installed under %s", host.Prefix)
	}
	configuration, err := releaseConfiguration(host, manifest.CurrentID)
	if err != nil {
		return err
	}
	if err := removePreloadEntry(host); err != nil {
		return err
	}
	if host.System.AlloyIsActive() {
		if err := host.System.StopAlloy(); err != nil {
			return err
		}
	}
	if err := removeConfiguration(host, configuration, purge); err != nil {
		return err
	}
	if purge {
		if err := os.RemoveAll(host.Path("/var/lib/alloy")); err != nil {
			return err
		}
	}
	if err := host.System.ReloadServiceManager(); err != nil {
		return err
	}
	return removePrefixDirectory(host)
}

func removePrefixDirectory(host Host) error {
	if filepath.Clean(host.Prefix) == "/" {
		return fmt.Errorf("refusing to remove /")
	}
	return os.RemoveAll(host.PrefixDirectory())
}
