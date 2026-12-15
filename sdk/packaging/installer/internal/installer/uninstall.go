package installer

import (
	"fmt"
	"os"
	"strings"
)

const alloyUnitDestination = "/etc/systemd/system/alloy.service"

type UninstallReport struct {
	RetainedReleases    []string
	KeptCredentialFiles []string
	KeptForeignFiles    []string
	ServiceLeftAlone    bool
	PurgeSkipped        string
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
	if err := host.System.RequireTrustedLocation(host.Prefix); err != nil {
		return UninstallReport{}, err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return UninstallReport{}, err
	}
	if !manifest.isInstalled() {
		return removeRetainedReleases(host, manifest, purge)
	}
	configuration := configurationFromManifest(manifest)
	if purge {
		configuration = withContractFiles(configuration)
	}
	if err := removePreloadEntry(host); err != nil {
		return UninstallReport{}, err
	}
	serviceIsOurs := alloyUnitIsOurs(host, manifest)
	if serviceIsOurs {
		if err := stopAndDisableAlloy(host); err != nil {
			return UninstallReport{}, err
		}
	}
	foreign, err := removeConfiguration(host, configuration, manifest, purge)
	if err != nil {
		return UninstallReport{KeptForeignFiles: foreign, ServiceLeftAlone: !serviceIsOurs}, err
	}
	purgeSkipped := ""
	if purge && serviceIsOurs {
		if err := removeAlloyState(host); err != nil {
			return UninstallReport{}, err
		}
	} else if purge {
		purgeSkipped = "/var/lib/alloy was kept, because alloy.service is not the installer's and may use it"
	}
	if err := host.System.ReloadServiceManager(); err != nil {
		return UninstallReport{}, err
	}
	retained, err := removeInstalledArtifacts(host, manifest)
	return UninstallReport{RetainedReleases: retained, KeptCredentialFiles: keptCredentialFiles(host, purge), KeptForeignFiles: foreign, ServiceLeftAlone: !serviceIsOurs, PurgeSkipped: purgeSkipped}, err
}

func alloyUnitIsOurs(host Host, manifest Manifest) bool {
	path := host.Path(alloyUnitDestination)
	if isSymlink(path) {
		return false
	}
	content, err := readFileIfPresent(path)
	return err == nil && unchangedSinceInstall(content, manifest.SharedFileHashes[alloyUnitDestination])
}

func removeRetainedReleases(host Host, manifest Manifest, purge bool) (UninstallReport, error) {
	if len(manifest.Releases) == 0 {
		return UninstallReport{}, fmt.Errorf("not installed under %s", host.Prefix)
	}
	if installWasInterruptedAfterActivation(host) {
		return UninstallReport{}, fmt.Errorf("an install under %s was interrupted after it had been activated; run the same install again to complete it, then uninstall", host.Prefix)
	}
	skipped := ""
	if purge {
		if skipped = replacementInstallation(host); skipped == "" {
			if err := purgeContractFilesAndAlloyState(host); err != nil {
				return UninstallReport{}, err
			}
		}
	}
	retained, err := removeInstalledArtifacts(host, manifest)
	return UninstallReport{RetainedReleases: retained, PurgeSkipped: skipped}, err
}

func installWasInterruptedAfterActivation(host Host) bool {
	content, _ := readFileIfPresent(host.PreloadFile())
	return fileExists(host.CurrentLink()) || containsPreloadEntry(string(content), host.InjectorLibraryPath())
}

func replacementInstallation(host Host) string {
	if packages := host.System.InstalledPackages(); len(packages) > 0 {
		return "packages are installed: " + strings.Join(packages, ", ")
	}
	if fragment := host.System.LoadedAlloyUnit(); fragment != "" {
		return "systemd loads alloy.service from " + fragment
	}
	content, err := readFileIfPresent(host.PreloadFile())
	if err != nil {
		return err.Error()
	}
	if others := otherInstallationEntries(string(content), ""); len(others) > 0 {
		return host.PreloadFile() + " lists another installation: " + strings.Join(others, ", ")
	}
	return ""
}

func purgeContractFilesAndAlloyState(host Host) error {
	if _, err := removeConfiguration(host, withContractFiles(nil), Manifest{}, true); err != nil {
		return err
	}
	return removeAlloyState(host)
}

func stopAndDisableAlloy(host Host) error {
	if err := host.System.StopAlloy(); err != nil {
		return err
	}
	return host.System.DisableAlloy()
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

func serviceUnitRunsFrom(host Host, id string) bool {
	content, _ := readFileIfPresent(host.Path(alloyUnitDestination))
	return strings.Contains(string(content), host.ReleasePath(id)+"/")
}

func removeInstalledArtifacts(host Host, manifest Manifest) ([]string, error) {
	if err := removeInterruptedExtractions(host); err != nil {
		return nil, err
	}
	var retained []string
	for _, id := range manifest.Releases {
		if host.System.ReleaseInUse(host.ReleasePath(id)) || serviceUnitRunsFrom(host, id) {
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
