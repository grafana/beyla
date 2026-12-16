package installer

import (
	"os"
	"strings"
	"testing"
)

func replaceWithLink(t *testing.T, host Host, destination, target string) {
	t.Helper()
	path := host.Path(destination)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(host.Path(destination[:strings.LastIndex(destination, "/")]), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func assertStillALink(t *testing.T, host Host, destination, target string) {
	t.Helper()
	actual, err := os.Readlink(host.Path(destination))
	if err != nil || actual != target {
		t.Fatalf("%s: %q, %v", destination, actual, err)
	}
}

func TestUninstallKeepsADanglingLinkOfTheAdministrator(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	replaceWithLink(t, host, javaConfig, "/nowhere/java.conf")
	report, err := Uninstall(host, false)
	if err != nil {
		t.Fatal(err)
	}
	assertStillALink(t, host, javaConfig, "/nowhere/java.conf")
	if len(report.KeptForeignFiles) != 1 || report.KeptForeignFiles[0] != javaConfig {
		t.Fatalf("got %v", report.KeptForeignFiles)
	}
}

func TestUninstallKeepsALinkWhoseTargetHasTheContentTheInstallerWrote(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	content := readHostFile(t, host, javaConfig)
	copyPath := host.Path("/srv/java.conf")
	writeHostFile(t, host, "/srv/java.conf", content)
	replaceWithLink(t, host, javaConfig, copyPath)
	mustUninstall(t, host, false)
	assertStillALink(t, host, javaConfig, copyPath)
}

func TestUninstallKeepsALinkedEditableConfigurationFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	replaceWithLink(t, host, environmentConfig, "/nowhere/env.conf")
	mustUninstall(t, host, false)
	assertStillALink(t, host, environmentConfig, "/nowhere/env.conf")
}

func TestInstallRefusesToReplaceADanglingLinkWhereItWritesAUnit(t *testing.T) {
	host, _ := testHost(t)
	replaceWithLink(t, host, serviceUnit, "/nowhere/alloy.service")
	err := installError(t, host, "1-aaa")
	if err == nil || !strings.Contains(err.Error(), serviceUnit) {
		t.Fatalf("got %v", err)
	}
	assertStillALink(t, host, serviceUnit, "/nowhere/alloy.service")
}

func TestUpgradeWritesTheNewDefaultBesideALinkedConfigurationFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	replaceWithLink(t, host, environmentConfig, "/nowhere/env.conf")
	mustInstall(t, host, "2-bbb", "two")
	assertStillALink(t, host, environmentConfig, "/nowhere/env.conf")
	assertEqual(t, readHostFile(t, host, environmentConfig+".new"), "OTEL_EXPORTER_OTLP_ENDPOINT=default-two\n")
}

func TestAPayloadDoesNotReplaceALinkOfTheAdministrator(t *testing.T) {
	host, _ := testHost(t)
	replaceWithLink(t, host, configAlloyPath, "/nowhere/config.alloy")
	err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{Payload: newPayload("config.alloy", "x\n")})
	if err == nil || !strings.Contains(err.Error(), "config.alloy") {
		t.Fatalf("got %v", err)
	}
	assertStillALink(t, host, configAlloyPath, "/nowhere/config.alloy")
}
