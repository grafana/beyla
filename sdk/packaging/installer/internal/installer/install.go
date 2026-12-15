package installer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type InstallOptions struct {
	Force    bool
	Start    bool
	Payload  *Payload
	Warnings io.Writer
}

func Install(host Host, release Release, archive []byte, options InstallOptions) error {
	if err := verifyInstallable(host, release); err != nil {
		return err
	}
	unlock, err := lockHost(host, true)
	if err != nil {
		return err
	}
	defer unlock()
	if err := host.System.RequireTrustedLocation(host.Prefix); err != nil {
		return err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	if err := verifyPrefixOwnership(host); err != nil {
		return err
	}
	if err := verifyNoForeignUnit(host); err != nil {
		return err
	}
	if isDowngrade(manifest.Current, releaseRef(release)) && !options.Force {
		return fmt.Errorf("revision %s is installed, %s would be a downgrade; use --force", manifest.Current.Revision, release.Revision)
	}
	provisioning, err := planProvisioning(host, manifest, options.Payload)
	if err != nil {
		return err
	}
	if err := removeInterruptedExtractions(host); err != nil {
		return err
	}
	created, intent, err := ensureVersionDirectory(host, manifest, release, archive)
	if err != nil {
		return err
	}
	activated, err := activateAndRecord(host, manifest, releaseRef(release), activation{options: options, provisioning: provisioning})
	if err != nil {
		if created {
			err = settleFailedRelease(host, release.ID, err, intent)
		}
		return err
	}
	warnAboutAlloyEnvironmentPermissions(host, options.Warnings)
	pruneAfterCommit(host, activated, options.Warnings)
	return nil
}

type recoveryFailure struct {
	err error
}

func (f *recoveryFailure) Error() string { return "recovery failed: " + f.err.Error() }
func (f *recoveryFailure) Unwrap() error { return f.err }

func settleFailedRelease(host Host, id string, failure error, intent releaseIntent) error {
	var recovery *recoveryFailure
	if !errors.As(failure, &recovery) && !host.System.ReleaseInUse(host.ReleasePath(id)) {
		return errors.Join(failure, os.RemoveAll(host.VersionDirectory(id)), intent.forget(host))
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

func Rollback(host Host, warnings io.Writer) error {
	if err := host.System.RequireRoot(); err != nil {
		return err
	}
	unlock, err := lockHost(host, false)
	if err != nil {
		return err
	}
	defer unlock()
	if err := host.System.RequireTrustedLocation(host.Prefix); err != nil {
		return err
	}
	if err := verifyNoForeignUnit(host); err != nil {
		return err
	}
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	if manifest.Previous.ID == "" || !manifest.owns(manifest.Previous.ID) || !fileExists(host.VersionDirectory(manifest.Previous.ID)) {
		return fmt.Errorf("no previous release to roll back to")
	}
	activated, err := activateAndRecord(host, manifest, manifest.Previous, activation{})
	if err != nil {
		return err
	}
	pruneAfterCommit(host, activated, warnings)
	return nil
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

func ensureVersionDirectory(host Host, manifest Manifest, release Release, archive []byte) (bool, releaseIntent, error) {
	versionDirectory := host.VersionDirectory(release.ID)
	if fileExists(versionDirectory) {
		if !manifest.owns(release.ID) {
			return false, releaseIntent{}, fmt.Errorf("%s exists and was not created by this installer", versionDirectory)
		}
		return false, releaseIntent{}, nil
	}
	intent, err := recordReleaseIntent(host, manifest, release.ID)
	if err != nil {
		return false, intent, errors.Join(err, intent.forget(host))
	}
	extraction, err := os.MkdirTemp(host.PrefixDirectory(), ".extract-")
	if err != nil {
		return false, intent, errors.Join(err, intent.forget(host))
	}
	if err := extractIntoPlace(extraction, versionDirectory, archive); err != nil {
		return false, intent, errors.Join(err, os.RemoveAll(extraction), intent.forget(host))
	}
	return true, intent, nil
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

type activation struct {
	options      InstallOptions
	provisioning provisioningPlan
}

func activateAndRecord(host Host, manifest Manifest, target ReleaseRef, request activation) (Manifest, error) {
	configuration, err := releaseConfiguration(host, target.ID)
	if err != nil {
		return manifest, err
	}
	configuration = withPayloadFiles(configuration, request.options.Payload)
	activated := manifest.withHashesCopied().withRelease(target.ID).withCurrent(target)
	run := &activationRun{host: host, target: target, configuration: configuration, request: request, activated: &activated}
	run.alloyWasRunning = host.System.AlloyIsActive()
	run.alloyWasEnabled = host.System.AlloyIsEnabled()
	if err := run.apply(); err != nil {
		if recovery := run.transaction.rollback(); recovery != nil {
			err = errors.Join(err, &recoveryFailure{recovery})
		}
		return manifest, err
	}
	return activated, nil
}

type activationRun struct {
	host            Host
	target          ReleaseRef
	configuration   []configurationFile
	request         activation
	activated       *Manifest
	transaction     transaction
	alloyWasRunning bool
	alloyWasEnabled bool
	servicesChanged bool
}

func (r *activationRun) apply() error {
	r.transaction.undo = append(r.transaction.undo, r.restoreServicesIfChanged)
	steps := []func() error{
		r.verifyOwnership,
		r.preserveState,
		r.writeConfiguration,
		r.validateProvisionedConfiguration,
		r.switchRelease,
		r.reloadServices,
		r.restartRunningAlloy,
		r.startAlloy,
		r.saveManifest,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func (r *activationRun) restoreServicesIfChanged() error {
	if !r.servicesChanged {
		return nil
	}
	return restoreServices(r.host, r.alloyWasRunning)
}

func (r *activationRun) verifyOwnership() error {
	if err := verifySingleInstallation(r.host); err != nil {
		return err
	}
	return verifySharedFiles(r.host, *r.activated, r.configuration)
}

func (r *activationRun) preserveState() error {
	return preserveActivationState(&r.transaction, r.host, r.configuration)
}

func (r *activationRun) writeConfiguration() error {
	return writeConfiguration(r.host, r.configuration, r.activated, r.request.options.Warnings)
}

func (r *activationRun) validateProvisionedConfiguration() error {
	plan := r.request.provisioning
	if !plan.validate {
		return nil
	}
	binary := filepath.Join(r.host.VersionDirectory(r.target.ID), "alloy", "alloy")
	config := r.host.Path(payloadDestination("config.alloy"))
	return r.host.System.ValidateAlloyConfig(binary, config, plan.credentials)
}

func (r *activationRun) switchRelease() error {
	if err := replaceSymlinkAtomically(r.host.CurrentLink(), r.target.ID); err != nil {
		return err
	}
	return addPreloadEntry(r.host)
}

func (r *activationRun) reloadServices() error {
	r.servicesChanged = true
	if err := r.host.System.ReloadServiceManager(); err != nil {
		return fmt.Errorf("reloading the service manager: %w", err)
	}
	return nil
}

func (r *activationRun) restartRunningAlloy() error {
	if !r.alloyWasRunning {
		return nil
	}
	if err := r.host.System.RestartAlloy(); err != nil {
		return fmt.Errorf("restarting alloy: %w", err)
	}
	return nil
}

func (r *activationRun) startAlloy() error {
	if !r.request.options.Start {
		return nil
	}
	if err := r.enableAlloy(); err != nil {
		return err
	}
	if r.alloyWasRunning {
		return nil
	}
	r.transaction.undo = append(r.transaction.undo, r.host.System.StopAlloy)
	if err := r.host.System.StartAlloy(); err != nil {
		return fmt.Errorf("starting alloy: %w", err)
	}
	return nil
}

func (r *activationRun) enableAlloy() error {
	if r.alloyWasEnabled {
		return nil
	}
	if err := r.host.System.EnableAlloy(); err != nil {
		return fmt.Errorf("enabling alloy: %w", err)
	}
	r.transaction.undo = append(r.transaction.undo, r.host.System.DisableAlloy)
	return nil
}

func (r *activationRun) saveManifest() error {
	return saveManifest(r.host, *r.activated)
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

func pruneAfterCommit(host Host, manifest Manifest, warnings io.Writer) {
	if err := pruneReleases(host, manifest); err != nil && warnings != nil {
		fmt.Fprintf(warnings, "warning: old releases could not be removed and stay recorded; a later install or rollback retries: %v\n", err)
	}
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
