package installer

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func hostWithAReleaseThatCannotBeRemoved(t *testing.T) Host {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root removes read-only directories")
	}
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	mustInstall(t, host, "2", "two")
	locked := host.VersionDirectory("1") + "/alloy"
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	return host
}

func assertCurrent(t *testing.T, host Host, id string) {
	t.Helper()
	target, err := os.Readlink(host.CurrentLink())
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, target, id)
	manifest, err := loadManifest(host)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, manifest.Current.ID, id)
}

func TestAFailedCleanupAfterAnInstallIsAWarningNotAFailure(t *testing.T) {
	host := hostWithAReleaseThatCannotBeRemoved(t)
	var warnings bytes.Buffer
	err := Install(host, testRelease("3"), testArchive(t, "three"), InstallOptions{Warnings: &warnings})
	if err != nil {
		t.Fatalf("the installation was committed: %v", err)
	}
	if !strings.Contains(warnings.String(), "warning: old releases could not be removed") || !strings.Contains(warnings.String(), host.VersionDirectory("1")) {
		t.Fatalf("got %q", warnings.String())
	}
	assertCurrent(t, host, "3")
	manifest, _ := loadManifest(host)
	if !manifest.owns("1") {
		t.Fatalf("release 1 is no longer recorded: %v", manifest.Releases)
	}
}

func TestAFailedCleanupAfterARollbackIsAWarningNotAFailure(t *testing.T) {
	host := hostWithAReleaseThatCannotBeRemoved(t)
	mustInstall(t, host, "3", "three")
	var warnings bytes.Buffer
	if err := Rollback(host, &warnings); err != nil {
		t.Fatalf("the rollback was committed: %v", err)
	}
	if !strings.Contains(warnings.String(), "warning: old releases could not be removed") {
		t.Fatalf("got %q", warnings.String())
	}
	assertCurrent(t, host, "2")
}

func TestARetainedReleaseIsRemovedByALaterInstall(t *testing.T) {
	host := hostWithAReleaseThatCannotBeRemoved(t)
	mustInstall(t, host, "3", "three")
	if err := os.Chmod(host.VersionDirectory("1")+"/alloy", 0o755); err != nil {
		t.Fatal(err)
	}
	mustInstall(t, host, "4", "four")
	assertMissing(t, host, host.VersionDirectory("1"))
	manifest, _ := loadManifest(host)
	if manifest.owns("1") {
		t.Fatalf("release 1 is still recorded: %v", manifest.Releases)
	}
}
