package installer

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

const (
	configAlloyPath = "/etc/grafana-opentelemetry/config.alloy"
	alloyEnvPath    = "/etc/grafana-opentelemetry/alloy.env"
	envConfPath     = "/etc/grafana-opentelemetry/env.conf"
	secretLine      = "GCLOUD_RW_API_KEY=glc_synthetic_secret_value\n"
)

func newPayload(pairs ...string) *Payload {
	files := map[string][]byte{}
	for index := 0; index < len(pairs); index += 2 {
		files[pairs[index]] = []byte(pairs[index+1])
	}
	return &Payload{Files: files}
}

func installPayload(t *testing.T, host Host, id, marker string, payload *Payload) error {
	return installWithOptions(t, host, id, marker, InstallOptions{Payload: payload})
}

func installWithOptions(t *testing.T, host Host, id, marker string, options InstallOptions) error {
	return Install(host, testRelease(id), testArchive(t, marker), options)
}

func mustInstallPayload(t *testing.T, host Host, id, marker string, payload *Payload) {
	t.Helper()
	if err := installPayload(t, host, id, marker, payload); err != nil {
		t.Fatal(err)
	}
}

func mustInstallWith(t *testing.T, host Host, id, marker string, options InstallOptions) {
	t.Helper()
	if err := installWithOptions(t, host, id, marker, options); err != nil {
		t.Fatal(err)
	}
}

func fullPayload() *Payload {
	return newPayload("config.alloy", "provisioned-config\n", "alloy.env", secretLine, "env.conf", "OTEL_SERVICE_NAMESPACE=prod\n")
}

func TestPayloadFilesAreWrittenOnInstall(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	assertEqual(t, readHostFile(t, host, configAlloyPath), "provisioned-config\n")
	assertEqual(t, readHostFile(t, host, alloyEnvPath), secretLine)
	assertEqual(t, readHostFile(t, host, envConfPath), "OTEL_SERVICE_NAMESPACE=prod\n")
}

func TestPayloadFilesGetTheModesOfTheInstaller(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	assertMode(t, host.Path(alloyEnvPath), 0o600)
	assertMode(t, host.Path(configAlloyPath), 0o644)
	assertMode(t, host.Path(envConfPath), 0o644)
}

func TestPayloadFilesAreNeverWrittenAsNewDefaults(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	for _, path := range []string{configAlloyPath, alloyEnvPath, envConfPath} {
		assertMissing(t, host, path+".new")
	}
}

func TestInstallRecordsProvisionedPathsAndNeverTheirContents(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	manifest, err := loadManifest(host)
	if err != nil || len(manifest.Provisioned) != 3 {
		t.Fatalf("got %v, %v", manifest, err)
	}
	if strings.Contains(readHostFile(t, host, DefaultPrefix+"/manifest.json"), "glc_synthetic_secret_value") {
		t.Fatal("the manifest holds a secret")
	}
}

func TestGenericUpgradeKeepsProvisionedFilesAndWritesNewDefaults(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readHostFile(t, host, configAlloyPath), "provisioned-config\n")
	assertEqual(t, readHostFile(t, host, envConfPath), "OTEL_SERVICE_NAMESPACE=prod\n")
	assertEqual(t, readHostFile(t, host, alloyEnvPath), secretLine)
	assertEqual(t, readHostFile(t, host, configAlloyPath+".new"), "default-config-two\n")
	assertMissing(t, host, alloyEnvPath+".new")
}

func TestNewPayloadRotatesProvisionedFiles(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	mustInstallPayload(t, host, "2-bbb", "two", newPayload("alloy.env", "GCLOUD_RW_API_KEY=rotated\n"))
	assertEqual(t, readHostFile(t, host, alloyEnvPath), "GCLOUD_RW_API_KEY=rotated\n")
}

func TestPayloadReplacesADefaultFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstallPayload(t, host, "2-bbb", "two", newPayload("config.alloy", "from-payload\n"))
	assertEqual(t, readHostFile(t, host, configAlloyPath), "from-payload\n")
	assertMissing(t, host, configAlloyPath+".new")
}

func TestPayloadRejectedWhenAnyTargetWasEdited(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, configAlloyPath, "edited by the administrator\n")
	before := snapshotHost(t, host)
	err := installPayload(t, host, "2-bbb", "two", newPayload("config.alloy", "from-payload\n", "alloy.env", secretLine))
	if err == nil || !strings.Contains(err.Error(), "config.alloy") || strings.Contains(err.Error(), "glc_synthetic_secret_value") {
		t.Fatalf("got %v", err)
	}
	assertHostUnchanged(t, host, before)
}

func TestPayloadRejectedWhenAProvisionedFileWasEditedLater(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	writeHostFile(t, host, alloyEnvPath, "GCLOUD_RW_API_KEY=changed-by-hand\n")
	before := snapshotHost(t, host)
	if err := installPayload(t, host, "2-bbb", "two", fullPayload()); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestPayloadRejectedForFilesWrittenBeforeTheInstaller(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, alloyEnvPath, "GCLOUD_RW_API_KEY=written-by-hand\n")
	before := snapshotHost(t, host)
	if err := installPayload(t, host, "1-aaa", "one", fullPayload()); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestPayloadIdenticalToAnAdministratorOwnedFileIsRejected(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, alloyEnvPath, secretLine)
	before := snapshotHost(t, host)
	if err := installPayload(t, host, "1-aaa", "one", newPayload("alloy.env", secretLine)); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestOmittedProvisionedFilesAreNotOverwritten(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	mustInstallPayload(t, host, "2-bbb", "two", newPayload("alloy.env", "GCLOUD_RW_API_KEY=rotated\n"))
	assertEqual(t, readHostFile(t, host, configAlloyPath), "provisioned-config\n")
	assertEqual(t, readHostFile(t, host, envConfPath), "OTEL_SERVICE_NAMESPACE=prod\n")
}

func TestOmittedDefaultFilesFollowTheOrdinaryUpdateRules(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstallPayload(t, host, "2-bbb", "two", newPayload("alloy.env", secretLine))
	assertEqual(t, readHostFile(t, host, configAlloyPath), "default-config-two\n")
}

func TestEachDestinationHasOneConfigurationEntry(t *testing.T) {
	defaults := []configurationFile{{destination: configAlloyPath, content: []byte("default"), editable: true}}
	merged := withPayloadFiles(defaults, newPayload("config.alloy", "payload", "alloy.env", "A=b\n"))
	seen := map[string]int{}
	for _, file := range merged {
		seen[file.destination]++
	}
	if len(merged) != 2 || seen[configAlloyPath] != 1 || !bytes.Equal(merged[0].content, []byte("payload")) {
		t.Fatalf("got %v", merged)
	}
}

func TestValidationRunsOnTheProvisionedConfiguration(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	if len(system.validations) != 1 {
		t.Fatalf("validated %d times", len(system.validations))
	}
	run := system.validations[0]
	assertEqual(t, run.binary, host.VersionDirectory("1-aaa")+"/alloy/alloy")
	assertEqual(t, run.config, host.Path(configAlloyPath))
	assertEqual(t, strings.Join(run.environment, ","), "GCLOUD_RW_API_KEY=glc_synthetic_secret_value")
	if !run.hideOutput {
		t.Fatal("the output was not hidden although credentials are configured")
	}
}

func TestValidationShowsOutputWhenNoCredentialsAreInvolved(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", newPayload("config.alloy", "x\n"))
	if len(system.validations) != 1 || system.validations[0].hideOutput {
		t.Fatalf("got %v", system.validations)
	}
}

func TestCredentialOnlyProvisioningValidatesTheAdministratorsConfiguration(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, configAlloyPath, "edited by the administrator\n")
	mustInstallPayload(t, host, "2-bbb", "two", newPayload("alloy.env", secretLine))
	if len(system.validations) != 1 || system.validations[0].config != host.Path(configAlloyPath) {
		t.Fatalf("got %v", system.validations)
	}
	assertEqual(t, readHostFile(t, host, configAlloyPath), "edited by the administrator\n")
}

func TestConfigurationOnlyProvisioningValidatesWithTheExistingEnvironment(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", newPayload("alloy.env", secretLine))
	mustInstallPayload(t, host, "2-bbb", "two", newPayload("config.alloy", "new-config\n"))
	last := system.validations[len(system.validations)-1]
	assertEqual(t, strings.Join(last.environment, ","), "GCLOUD_RW_API_KEY=glc_synthetic_secret_value")
}

func TestGenericUpgradesAndEnvironmentOnlyPayloadsDoNotValidate(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", newPayload("env.conf", "A=b\n"))
	mustInstall(t, host, "2-bbb", "two")
	if len(system.validations) != 0 {
		t.Fatalf("validated %d times", len(system.validations))
	}
}

func TestFailedValidationLeavesNothingBehind(t *testing.T) {
	host, system := testHost(t)
	before := snapshotHost(t, host)
	system.validateFails = true
	if err := installPayload(t, host, "1-aaa", "one", fullPayload()); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestFailedValidationOfAnUpgradeRestoresTheProvisionedFiles(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	before := snapshotHost(t, host)
	system.validateFails = true
	if err := installPayload(t, host, "2-bbb", "two", newPayload("alloy.env", "GCLOUD_RW_API_KEY=rotated\n")); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
	assertMode(t, host.Path(alloyEnvPath), 0o600)
}

func TestExistingAlloyEnvironmentOutsideTheSupportedSyntaxRejectsValidation(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", newPayload("alloy.env", secretLine))
	writeHostFile(t, host, alloyEnvPath, "export A=b\n")
	if err := installPayload(t, host, "2-bbb", "two", newPayload("config.alloy", "x\n")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestPayloadWithUnsupportedEnvironmentSyntaxIsRejectedBeforeAnyChange(t *testing.T) {
	if _, err := encodePayload(map[string][]byte{"alloy.env": []byte("export A=b\n")}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestStartEnablesAndStartsAlloy(t *testing.T) {
	host, system := testHost(t)
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Start: true})
	if !system.enabled || !system.active || system.started != 1 {
		t.Fatalf("enabled=%v active=%v started=%d", system.enabled, system.active, system.started)
	}
	manifest, _ := loadManifest(host)
	if !manifest.EnabledByInstaller {
		t.Fatal("the enablement was not recorded")
	}
}

func TestInstallWithoutStartNeverEnablesOrStartsAlloy(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	if system.enabled || system.active || system.enabledCount != 0 || system.started != 0 {
		t.Fatal("alloy was activated")
	}
}

func TestStartRestartsARunningAlloyOnceAndDoesNotStartItAgain(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.active = true
	mustInstallWith(t, host, "2-bbb", "two", InstallOptions{Start: true})
	if system.restarted != 1 || system.started != 0 {
		t.Fatalf("restarted=%d started=%d", system.restarted, system.started)
	}
}

func TestAdministratorEnablementIsNeverRecordedOrUndone(t *testing.T) {
	host, system := testHost(t)
	system.enabled = true
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Start: true})
	manifest, _ := loadManifest(host)
	if manifest.EnabledByInstaller {
		t.Fatal("recorded the administrator's enablement")
	}
	mustUninstall(t, host, false)
	if system.disabled != 0 || !system.enabled {
		t.Fatal("disabled a unit the installer did not enable")
	}
}

func TestUninstallDisablesTheUnitTheInstallerEnabled(t *testing.T) {
	host, system := testHost(t)
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Start: true})
	mustUninstall(t, host, false)
	if system.enabled || system.disabled != 1 || system.stopped != 1 {
		t.Fatalf("enabled=%v disabled=%d stopped=%d", system.enabled, system.disabled, system.stopped)
	}
}

func TestEnablementOwnershipSurvivesLaterInstallsWithoutStart(t *testing.T) {
	host, system := testHost(t)
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Start: true})
	mustInstall(t, host, "2-bbb", "two")
	mustUninstall(t, host, false)
	if system.disabled != 1 {
		t.Fatalf("disabled %d times", system.disabled)
	}
}

func TestRollbackNeverChangesEnablement(t *testing.T) {
	host, system := testHost(t)
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Start: true})
	mustInstall(t, host, "2-bbb", "two")
	if err := Rollback(host, nil); err != nil {
		t.Fatal(err)
	}
	if !system.enabled || system.disabled != 0 || system.enabledCount != 1 {
		t.Fatalf("enabled=%v disabled=%d enabledCount=%d", system.enabled, system.disabled, system.enabledCount)
	}
}

func TestFailedStartUndoesTheEnablementOfThisRun(t *testing.T) {
	host, system := testHost(t)
	before := snapshotHost(t, host)
	system.startFails = true
	if err := installWithOptions(t, host, "1-aaa", "one", InstallOptions{Start: true}); err == nil {
		t.Fatal("expected an error")
	}
	if system.enabled || system.disabled != 1 {
		t.Fatalf("enabled=%v disabled=%d", system.enabled, system.disabled)
	}
	assertHostUnchanged(t, host, before)
}

func TestFailedEnableLeavesNothingBehind(t *testing.T) {
	host, system := testHost(t)
	before := snapshotHost(t, host)
	system.enableFails = true
	if err := installWithOptions(t, host, "1-aaa", "one", InstallOptions{Start: true}); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestFailedStartKeepsAdministratorEnablement(t *testing.T) {
	host, system := testHost(t)
	system.enabled = true
	system.startFails = true
	if err := installWithOptions(t, host, "1-aaa", "one", InstallOptions{Start: true}); err == nil {
		t.Fatal("expected an error")
	}
	if !system.enabled || system.disabled != 0 {
		t.Fatal("undid the administrator's enablement")
	}
}

func TestUninstallKeepsProvisionedFilesAndNamesTheCredentials(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	report, err := Uninstall(host, false)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, alloyEnvPath), secretLine)
	assertEqual(t, readHostFile(t, host, configAlloyPath), "provisioned-config\n")
	assertEqual(t, strings.Join(report.KeptCredentialFiles, ","), alloyEnvPath)
}

func TestPurgeRemovesProvisionedFiles(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	report, err := Uninstall(host, true)
	if err != nil || len(report.KeptCredentialFiles) != 0 {
		t.Fatalf("got %v, %v", report, err)
	}
	assertNothingLeftExcept(t, host, "")
}

func TestProvisioningAfterAPlainUninstallIsRejected(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	mustUninstall(t, host, false)
	err := installPayload(t, host, "2-bbb", "two", newPayload("alloy.env", "GCLOUD_RW_API_KEY=another\n"))
	if err == nil || !strings.Contains(err.Error(), "remove them first") {
		t.Fatalf("got %v", err)
	}
}

func TestAlloyEnvironmentIsNeverReferencedByTheApplicationConfiguration(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	for _, path := range []string{envConfPath, "/etc/opentelemetry/injector/conf.d/grafana-opentelemetry.conf", "/etc/opentelemetry/injector/conf.d/java.conf", "/etc/opentelemetry/injector/conf.d/python.conf", "/etc/opentelemetry/injector/conf.d/nodejs.conf", "/etc/opentelemetry/injector/conf.d/ruby.conf", "/etc/opentelemetry/injector/conf.d/dotnet.conf"} {
		if content := readHostFile(t, host, path); strings.Contains(content, "alloy.env") || strings.Contains(content, "glc_synthetic_secret_value") {
			t.Errorf("%s refers to the Alloy environment", path)
		}
	}
}

func TestOnlyTheAlloyUnitReadsTheAlloyEnvironment(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	unit := readHostFile(t, host, "/etc/systemd/system/alloy.service")
	if !strings.Contains(unit, "EnvironmentFile=-/etc/grafana-opentelemetry/alloy.env\n") {
		t.Fatalf("unexpected unit: %s", unit)
	}
}

func TestGenericInstallCreatesNoAlloyEnvironment(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	assertMissing(t, host, alloyEnvPath)
}

func TestFilesListsTheProvisionedAlloyEnvironment(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	files, err := InstalledFiles(host)
	if err != nil || !isOneOf(alloyEnvPath, files) {
		t.Fatalf("got %v, %v", files, err)
	}
}

func TestInstallWarnsAboutAnAlloyEnvironmentOthersCanRead(t *testing.T) {
	host, _ := testHost(t)
	var warnings bytes.Buffer
	writeHostFile(t, host, alloyEnvPath, secretLine)
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Warnings: &warnings})
	if !strings.Contains(warnings.String(), "alloy.env") || strings.Contains(warnings.String(), "glc_synthetic_secret_value") {
		t.Fatalf("got %q", warnings.String())
	}
}

func TestInstallDoesNotWarnAboutARestrictedAlloyEnvironment(t *testing.T) {
	host, _ := testHost(t)
	var warnings bytes.Buffer
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Payload: newPayload("alloy.env", secretLine), Warnings: &warnings})
	if warnings.Len() != 0 {
		t.Fatalf("got %q", warnings.String())
	}
}

func TestWarningAboutAReadablePersonalizedExecutable(t *testing.T) {
	path := t.TempDir() + "/personalized"
	os.WriteFile(path, []byte("x"), 0o755)
	info, _ := os.Stat(path)
	var warnings bytes.Buffer
	WarnAboutPersonalizedExecutable(info, newPayload("alloy.env", secretLine), &warnings)
	if !strings.Contains(warnings.String(), "credentials") || strings.Contains(warnings.String(), "glc_synthetic_secret_value") {
		t.Fatalf("got %q", warnings.String())
	}
}

func TestNoWarningForAPrivatePersonalizedExecutable(t *testing.T) {
	path := t.TempDir() + "/personalized"
	os.WriteFile(path, []byte("x"), 0o700)
	info, _ := os.Stat(path)
	var warnings bytes.Buffer
	WarnAboutPersonalizedExecutable(info, newPayload("alloy.env", secretLine), &warnings)
	WarnAboutPersonalizedExecutable(info, newPayload("env.conf", "A=b\n"), &warnings)
	if warnings.Len() != 0 {
		t.Fatalf("got %q", warnings.String())
	}
}

func TestPurgeRemovesAnAlloyEnvironmentTheInstallerDoesNotOwn(t *testing.T) {
	host, _ := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	mustUninstall(t, host, false)
	mustInstall(t, host, "2-bbb", "two")
	mustUninstall(t, host, true)
	assertNothingLeftExcept(t, host, "")
}

func TestRetainedReleasesKeepNoConfigurationOwnership(t *testing.T) {
	host, system := testHost(t)
	mustInstallWith(t, host, "1-aaa", "one", InstallOptions{Payload: fullPayload(), Start: true})
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustUninstall(t, host, false)
	manifest, err := loadManifest(host)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Provisioned) != 0 || len(manifest.EditableFileHashes) != 0 || manifest.EnabledByInstaller || manifest.isInstalled() || !manifest.owns("1-aaa") {
		t.Fatalf("got %+v", manifest)
	}
}

func TestConfigurationIsAdministratorOwnedAfterUninstallWithRetainedReleases(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustUninstall(t, host, false)
	before := snapshotHost(t, host)
	if err := installPayload(t, host, "2-bbb", "two", newPayload("alloy.env", "GCLOUD_RW_API_KEY=other\n")); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestRetainedReleaseIsRemovedLaterWithoutTouchingTheConfiguration(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustUninstall(t, host, false)
	system.inUse = nil
	mustUninstall(t, host, false)
	assertMissing(t, host, DefaultPrefix)
	assertEqual(t, readHostFile(t, host, alloyEnvPath), secretLine)
}

func TestPurgeAfterAnUninstallThatRetainedReleasesRemovesTheConfiguration(t *testing.T) {
	host, system := testHost(t)
	mustInstallPayload(t, host, "1-aaa", "one", fullPayload())
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustUninstall(t, host, false)
	system.inUse = nil
	mustUninstall(t, host, true)
	assertNothingLeftExcept(t, host, "")
}

func TestPurgeAfterAnUninstallThatRetainedReleasesRemovesTheAlloyState(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustUninstall(t, host, false)
	if err := os.MkdirAll(host.Path("/var/lib/alloy/data"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustUninstall(t, host, true)
	assertMissing(t, host, "/var/lib/alloy")
}
