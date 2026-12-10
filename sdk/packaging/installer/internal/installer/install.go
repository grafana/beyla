package installer

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func Install(host Host, release Release, archive []byte, force bool) error {
	if err := verifyInstallable(host, release); err != nil {
		return err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	if err := verifyPrefixOwnership(host); err != nil {
		return err
	}
	if isDowngrade(manifest.Current, releaseRef(release)) && !force {
		return fmt.Errorf("revision %s is installed, %s would be a downgrade; use --force", manifest.Current.Revision, release.Revision)
	}
	created, err := ensureVersionDirectory(host, manifest, release, archive)
	if err != nil {
		return err
	}
	activated, err := activateAndRecord(host, manifest, releaseRef(release))
	if err != nil {
		if created {
			err = settleFailedRelease(host, release.ID, err)
		}
		return err
	}
	return pruneReleases(host, activated)
}

type recoveryFailure struct {
	err error
}

func (f *recoveryFailure) Error() string { return "recovery failed: " + f.err.Error() }
func (f *recoveryFailure) Unwrap() error { return f.err }

func settleFailedRelease(host Host, id string, failure error) error {
	var recovery *recoveryFailure
	if !errors.As(failure, &recovery) && !host.System.ReleaseInUse(host.ReleasePath(id)) {
		return errors.Join(failure, os.RemoveAll(host.VersionDirectory(id)))
	}
	return errors.Join(failure, recordOwnership(host, id))
}

func recordOwnership(host Host, id string) error {
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	return saveManifest(host, manifest.withRelease(id))
}

func Rollback(host Host) error {
	if err := host.System.RequireRoot(); err != nil {
		return err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	if manifest.Previous.ID == "" || !manifest.owns(manifest.Previous.ID) || !fileExists(host.VersionDirectory(manifest.Previous.ID)) {
		return fmt.Errorf("no previous release to roll back to")
	}
	activated, err := activateAndRecord(host, manifest, manifest.Previous)
	if err != nil {
		return err
	}
	return pruneReleases(host, activated)
}

func verifyInstallable(host Host, release Release) error {
	if err := host.System.RequireRoot(); err != nil {
		return err
	}
	if release.Architecture != host.Architecture {
		return fmt.Errorf("this installer is for %s, the host is %s", release.Architecture, host.Architecture)
	}
	if !isSafeReleaseID(release.ID) {
		return fmt.Errorf("invalid release id %q", release.ID)
	}
	if installed := host.System.InstalledPackages(); len(installed) > 0 {
		return fmt.Errorf("installed as packages, remove them first: %s", strings.Join(installed, ", "))
	}
	return nil
}

func isSafeReleaseID(id string) bool {
	return id != "" && id != "." && id != ".." && id != "current" && !strings.ContainsAny(id, "/\x00") && !strings.HasPrefix(id, ".") && !strings.HasSuffix(id, ".json")
}

func verifyPrefixOwnership(host Host) error {
	if fileExists(host.ManifestPath()) {
		return nil
	}
	entries, err := os.ReadDir(host.PrefixDirectory())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s is not empty and was not created by this installer; use an empty --prefix", host.Prefix)
	}
	return nil
}

func isDowngrade(current, target ReleaseRef) bool {
	currentNumber, currentErr := strconv.Atoi(current.Revision)
	targetNumber, targetErr := strconv.Atoi(target.Revision)
	return currentErr == nil && targetErr == nil && targetNumber < currentNumber
}

func ensureVersionDirectory(host Host, manifest Manifest, release Release, archive []byte) (bool, error) {
	versionDirectory := host.VersionDirectory(release.ID)
	if fileExists(versionDirectory) {
		if !manifest.owns(release.ID) {
			return false, fmt.Errorf("%s exists and was not created by this installer", versionDirectory)
		}
		return false, nil
	}
	if err := os.MkdirAll(host.PrefixDirectory(), 0o755); err != nil {
		return false, err
	}
	extraction, err := os.MkdirTemp(host.PrefixDirectory(), ".extract-")
	if err != nil {
		return false, err
	}
	if err := extractIntoPlace(extraction, versionDirectory, archive); err != nil {
		return false, errors.Join(err, os.RemoveAll(extraction))
	}
	return true, nil
}

func extractIntoPlace(extraction, versionDirectory string, archive []byte) error {
	if err := extractArchive(bytes.NewReader(archive), extraction); err != nil {
		return err
	}
	if err := os.Chmod(extraction, 0o755); err != nil {
		return err
	}
	return os.Rename(extraction, versionDirectory)
}

func activateAndRecord(host Host, manifest Manifest, target ReleaseRef) (Manifest, error) {
	configuration, err := releaseConfiguration(host, target.ID)
	if err != nil {
		return manifest, err
	}
	activated := manifest.withHashesCopied().withRelease(target.ID).withCurrent(target)
	alloyWasRunning := host.System.AlloyIsActive()
	servicesChanged := false
	transaction := &transaction{}
	transaction.undo = append(transaction.undo, func() error {
		if !servicesChanged {
			return nil
		}
		return restoreServices(host, alloyWasRunning)
	})
	activate := func() error {
		if err := preserveActivationState(transaction, host, configuration); err != nil {
			return err
		}
		if err := writeConfiguration(host, configuration, activated.EditableFileHashes); err != nil {
			return err
		}
		if err := replaceSymlinkAtomically(host.CurrentLink(), target.ID); err != nil {
			return err
		}
		if err := addPreloadEntry(host); err != nil {
			return err
		}
		servicesChanged = true
		if err := host.System.ReloadServiceManager(); err != nil {
			return fmt.Errorf("reloading the service manager: %w", err)
		}
		if alloyWasRunning {
			if err := host.System.RestartAlloy(); err != nil {
				return fmt.Errorf("restarting alloy: %w", err)
			}
		}
		return saveManifest(host, activated)
	}
	if err := activate(); err != nil {
		if recovery := transaction.rollback(); recovery != nil {
			err = errors.Join(err, &recoveryFailure{recovery})
		}
		return manifest, err
	}
	return activated, nil
}

func preserveActivationState(transaction *transaction, host Host, configuration []configurationFile) error {
	paths := []string{host.PreloadFile(), host.ManifestPath()}
	for _, file := range configuration {
		path := host.Path(file.destination)
		paths = append(paths, path, path+newDefaultSuffix)
	}
	for _, path := range paths {
		if err := transaction.preserveFile(path); err != nil {
			return err
		}
	}
	transaction.preserveSymlink(host.CurrentLink())
	return nil
}

func restoreServices(host Host, alloyWasRunning bool) error {
	failures := []error{host.System.ReloadServiceManager()}
	if alloyWasRunning {
		failures = append(failures, host.System.RestartAlloy())
	}
	return errors.Join(failures...)
}

func pruneReleases(host Host, manifest Manifest) error {
	var removed []string
	var failure error
	for _, id := range manifest.Releases {
		if manifest.isWanted(id) || host.System.ReleaseInUse(host.ReleasePath(id)) {
			continue
		}
		if failure = os.RemoveAll(host.VersionDirectory(id)); failure != nil {
			break
		}
		removed = append(removed, id)
	}
	if len(removed) == 0 {
		return failure
	}
	return errors.Join(failure, saveManifest(host, manifest.withoutReleases(removed)))
}

func isOneOf(name string, names []string) bool {
	for _, candidate := range names {
		if name == candidate {
			return true
		}
	}
	return false
}
