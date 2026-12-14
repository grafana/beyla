package installer

import (
	"fmt"
	"os"
)

const alloyUnitDestination = "/etc/systemd/system/alloy.service"

type UninstallReport struct {
	RetainedReleases    []string
	KeptCredentialFiles []string
	KeptForeignFiles    []string
	ServiceLeftAlone    bool
}

func Uninstall(host Host, purge bool) (UninstallReport, error) {
	if err := host.System.RequireRoot(); err != nil {
		return UninstallReport{}, err
	}
	unlock, err := lockHost(host, false)
	if err != nil {
		return UninstallReport{}, err
	}
	defer unlock()
	manifest, err := loadManifest(host)
	if err != nil {
		return UninstallReport{}, err
	}
	if !manifest.isInstalled() {
		return removeRetainedReleases(host, manifest, purge)
	}
	configuration, err := releaseConfiguration(host, manifest.Current.ID)
	if err != nil {
		return UninstallReport{}, err
	}
	configuration = withProvisionedPaths(configuration, manifest)
	if purge {
		configuration = withContractFiles(configuration)
	}
	if err := removePreloadEntry(host); err != nil {
		return UninstallReport{}, err
	}
	serviceIsOurs := alloyUnitIsOurs(host, manifest)
	if serviceIsOurs {
		if err := stopAndDisableAlloy(host, manifest); err != nil {
			return UninstallReport{}, err
		}
	}
	foreign, err := removeConfiguration(host, configuration, manifest, purge)
	if err != nil {
		return UninstallReport{KeptForeignFiles: foreign, ServiceLeftAlone: !serviceIsOurs}, err
	}
	if purge {
		if err := removeAlloyState(host); err != nil {
			return UninstallReport{}, err
		}
	}
	if err := host.System.ReloadServiceManager(); err != nil {
		return UninstallReport{}, err
	}
	retained, err := removeInstalledArtifacts(host, manifest)
	return UninstallReport{RetainedReleases: retained, KeptCredentialFiles: keptCredentialFiles(host, purge), KeptForeignFiles: foreign, ServiceLeftAlone: !serviceIsOurs}, err
}

func alloyUnitIsOurs(host Host, manifest Manifest) bool {
	content, err := readFileIfPresent(host.Path(alloyUnitDestination))
	return err == nil && unchangedSinceInstall(content, manifest.SharedFileHashes[alloyUnitDestination])
}

func removeRetainedReleases(host Host, manifest Manifest, purge bool) (UninstallReport, error) {
	if len(manifest.Releases) == 0 {
		return UninstallReport{}, fmt.Errorf("not installed under %s", host.Prefix)
	}
	if purge {
		if err := purgeContractFilesAndAlloyState(host); err != nil {
			return UninstallReport{}, err
		}
	}
	retained, err := removeInstalledArtifacts(host, manifest)
	return UninstallReport{RetainedReleases: retained}, err
}

func purgeContractFilesAndAlloyState(host Host) error {
	if _, err := removeConfiguration(host, withContractFiles(nil), Manifest{}, true); err != nil {
		return err
	}
	return removeAlloyState(host)
}

func stopAndDisableAlloy(host Host, manifest Manifest) error {
	if host.System.AlloyIsActive() {
		if err := host.System.StopAlloy(); err != nil {
			return err
		}
	}
	if manifest.EnabledByInstaller {
		return host.System.DisableAlloy()
	}
	return nil
}

func keptCredentialFiles(host Host, purge bool) []string {
	if purge || !fileExists(host.Path(alloyEnvironmentDestination())) {
		return nil
	}
	return []string{alloyEnvironmentDestination()}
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
	if len(retained) > 0 {
		return retained, saveManifest(host, retainingOnly(retained))
	}
	if err := removeIfPresent(host.ManifestPath()); err != nil {
		return nil, err
	}
	os.Remove(host.PrefixDirectory())
	return nil, nil
}
