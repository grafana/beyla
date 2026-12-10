package installer

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

func Install(host Host, release Release, archive []byte) error {
	if err := verifyInstallable(host, release); err != nil {
		return err
	}
	if err := ensureVersionDirectory(host, release, archive); err != nil {
		return err
	}
	if err := activateRelease(host, release); err != nil {
		return err
	}
	return saveManifest(host, Manifest{CurrentID: release.ID})
}

func verifyInstallable(host Host, release Release) error {
	if err := host.System.RequireRoot(); err != nil {
		return err
	}
	if release.Architecture != host.Architecture {
		return fmt.Errorf("this installer is for %s, the host is %s", release.Architecture, host.Architecture)
	}
	if installed := host.System.InstalledPackages(); len(installed) > 0 {
		return fmt.Errorf("installed as packages, remove them first: %s", strings.Join(installed, ", "))
	}
	return nil
}

func ensureVersionDirectory(host Host, release Release, archive []byte) error {
	versionDirectory := host.VersionDirectory(release.ID)
	if fileExists(versionDirectory) {
		return nil
	}
	partialDirectory := versionDirectory + ".partial"
	if err := os.RemoveAll(partialDirectory); err != nil {
		return err
	}
	if err := extractArchive(bytes.NewReader(archive), partialDirectory); err != nil {
		return err
	}
	return os.Rename(partialDirectory, versionDirectory)
}

func activateRelease(host Host, release Release) error {
	configuration, err := releaseConfiguration(host, release.ID)
	if err != nil {
		return err
	}
	alloyWasRunning := host.System.AlloyIsActive()
	if err := writeConfiguration(host, configuration); err != nil {
		return err
	}
	if err := replaceSymlinkAtomically(host.CurrentLink(), release.ID); err != nil {
		return err
	}
	if err := addPreloadEntry(host); err != nil {
		return err
	}
	if err := host.System.ReloadServiceManager(); err != nil {
		return err
	}
	if alloyWasRunning {
		return host.System.RestartAlloy()
	}
	return nil
}
