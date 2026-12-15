package installer

import (
	"bytes"
	"strings"
	"testing"
)

const environmentConfig = "/etc/grafana-opentelemetry/env.conf"

func TestUpgradeKeepsANewDefaultTheAdministratorWroteAndSaysSo(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	writeHostFile(t, host, environmentConfig+".new", "ADMIN NOTES\n")
	var warnings bytes.Buffer
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{Warnings: &warnings}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warnings.String(), environmentConfig+".new") {
		t.Fatalf("got %q", warnings.String())
	}
	assertEqual(t, readHostFile(t, host, environmentConfig+".new"), "ADMIN NOTES\n")
	assertEqual(t, readHostFile(t, host, environmentConfig), "edited\n")
	assertEqual(t, readManifest(t, host).Current.ID, "2-bbb")
}

func TestUpgradeKeepsALinkedNewDefaultTheAdministratorCreated(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	replaceWithLink(t, host, environmentConfig+".new", "/nowhere/env.conf.new")
	mustInstall(t, host, "2-bbb", "two")
	assertStillALink(t, host, environmentConfig+".new", "/nowhere/env.conf.new")
}

func TestPlainUninstallRemovesTheNewDefaultItWroteAndKeepsTheEditedFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	mustUninstall(t, host, false)
	assertEqual(t, readHostFile(t, host, environmentConfig), "edited\n")
	assertMissing(t, host, environmentConfig+".new")
}

func TestAFreshInstallAfterAPlainUninstallFindsNoForeignNewDefault(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	mustUninstall(t, host, false)
	var warnings bytes.Buffer
	if err := Install(host, testRelease("3-ccc"), testArchive(t, "three"), InstallOptions{Warnings: &warnings}); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, warnings.String(), "")
	assertEqual(t, readHostFile(t, host, environmentConfig+".new"), "OTEL_EXPORTER_OTLP_ENDPOINT=default-three\n")
}

func TestUpgradeReplacesTheNewDefaultItWrote(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	mustInstall(t, host, "3-ccc", "three")
	assertEqual(t, readHostFile(t, host, environmentConfig+".new"), "OTEL_EXPORTER_OTLP_ENDPOINT=default-three\n")
}

func TestPurgeRemovesTheNewDefaultItWrote(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	mustUninstall(t, host, true)
	assertMissing(t, host, environmentConfig+".new")
}

func TestUninstallKeepsANewDefaultThatChangedSinceItWasWritten(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	writeHostFile(t, host, environmentConfig+".new", "ADMIN NOTES\n")
	report, err := Uninstall(host, true)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, environmentConfig+".new"), "ADMIN NOTES\n")
	if len(report.KeptForeignFiles) != 1 || report.KeptForeignFiles[0] != environmentConfig+".new" {
		t.Fatalf("got %v", report.KeptForeignFiles)
	}
}

func readManifest(t *testing.T, host Host) Manifest {
	t.Helper()
	manifest, err := loadManifest(host)
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}
