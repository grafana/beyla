package installer

import (
	"fmt"
	"os"
)

func Uninstall(host Host, purge bool) ([]string, error) {
	if err := host.System.RequireRoot(); err != nil {
		return nil, err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return nil, err
	}
	if !manifest.isInstalled() {
		if len(manifest.Releases) == 0 {
			return nil, fmt.Errorf("not installed under %s", host.Prefix)
		}
		return removeInstalledArtifacts(host, manifest)
	}
	configuration, err := releaseConfiguration(host, manifest.Current.ID)
	if err != nil {
		return nil, err
	}
	if err := removePreloadEntry(host); err != nil {
		return nil, err
	}
	if host.System.AlloyIsActive() {
		if err := host.System.StopAlloy(); err != nil {
			return nil, err
		}
	}
	if err := removeConfiguration(host, configuration, manifest.EditableFileHashes, purge); err != nil {
		return nil, err
	}
	if purge {
		if err := removeAlloyState(host); err != nil {
			return nil, err
		}
	}
	if err := host.System.ReloadServiceManager(); err != nil {
		return nil, err
	}
	return removeInstalledArtifacts(host, manifest)
}

func removeAlloyState(host Host) error {
	for _, path := range []string{"/var/lib/alloy", "/var/lib/private/alloy"} {
		if err := os.RemoveAll(host.Path(path)); err != nil {
			return err
		}
	}
	return nil
}

func removeInstalledArtifacts(host Host, manifest Manifest) ([]string, error) {
	var retained []string
	for _, id := range manifest.Releases {
		if host.System.ReleaseInUse(host.ReleasePath(id)) {
			retained = append(retained, id)
		} else if err := os.RemoveAll(host.VersionDirectory(id)); err != nil {
			return retained, err
		}
	}
	if err := removeIfPresent(host.CurrentLink()); err != nil {
		return retained, err
	}
	if err := removeIfPresent(host.CurrentLink() + newDefaultSuffix); err != nil {
		return retained, err
	}
	if len(retained) > 0 {
		manifest.Releases = retained
		return retained, saveManifest(host, manifest.withoutActiveReleases())
	}
	if err := removeIfPresent(host.ManifestPath()); err != nil {
		return nil, err
	}
	os.Remove(host.PrefixDirectory())
	return nil, nil
}
