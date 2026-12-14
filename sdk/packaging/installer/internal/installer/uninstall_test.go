package installer

import (
	"os"
	"testing"
)

func TestUninstallWorksAfterTheReleaseDirectoryWasLost(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	if err := os.RemoveAll(host.VersionDirectory("1-aaa")); err != nil {
		t.Fatal(err)
	}
	mustUninstall(t, host, false)
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, javaConfig)
	assertMissing(t, host, host.ManifestPath())
	assertEqual(t, readHostFile(t, host, environmentConfig), "edited\n")
}

func TestUninstallWorksAfterTheEtcTreeOfTheReleaseWasLost(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	if err := os.RemoveAll(host.VersionDirectory("1-aaa") + "/etc"); err != nil {
		t.Fatal(err)
	}
	mustUninstall(t, host, true)
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, environmentConfig)
	assertMissing(t, host, host.ManifestPath())
}

func TestUninstallRemovesTheFilesOfAnEarlierReleaseThatTheCurrentOneNoLongerHas(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	manifest := readManifest(t, host)
	manifest.SharedFileHashes["/etc/opentelemetry/injector/conf.d/gone.conf"] = hashOf([]byte("gone\n"))
	if err := saveManifest(host, manifest); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, host, "/etc/opentelemetry/injector/conf.d/gone.conf", "gone\n")
	mustUninstall(t, host, false)
	assertMissing(t, host, "/etc/opentelemetry/injector/conf.d/gone.conf")
}

func retainedOnlyInstallation(t *testing.T) (Host, *recordingSystem) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustUninstall(t, host, false)
	return host, system
}

func TestPurgeOfAnOldPrefixLeavesAnotherInstallationAlone(t *testing.T) {
	host, system := retainedOnlyInstallation(t)
	other := hostWithPrefix(host, "/opt/other")
	mustInstall(t, other, "2-bbb", "two")
	writeHostFile(t, host, "/var/lib/alloy/data", "keep")
	system.inUse = nil
	report, err := Uninstall(host, true)
	if err != nil || report.PurgeSkipped == "" {
		t.Fatalf("err=%v report=%+v", err, report)
	}
	if !fileExists(host.Path(environmentConfig)) || !fileExists(host.Path("/var/lib/alloy/data")) {
		t.Fatal("the other installation lost its configuration or data")
	}
	assertMissing(t, host, host.VersionDirectory("1-aaa"))
	assertMissing(t, host, host.ManifestPath())
}

func TestPurgeOfAnOldPrefixLeavesPackagesAlone(t *testing.T) {
	host, system := retainedOnlyInstallation(t)
	writeHostFile(t, host, environmentConfig, "packaged\n")
	system.packages = []string{"alloy"}
	system.inUse = nil
	report, err := Uninstall(host, true)
	if err != nil || report.PurgeSkipped == "" {
		t.Fatalf("err=%v report=%+v", err, report)
	}
	assertEqual(t, readHostFile(t, host, environmentConfig), "packaged\n")
}

func TestPurgeOfAnOldPrefixStillPurgesWhenNothingReplacedIt(t *testing.T) {
	host, system := retainedOnlyInstallation(t)
	writeHostFile(t, host, "/var/lib/alloy/data", "x")
	system.inUse = nil
	report, err := Uninstall(host, true)
	if err != nil || report.PurgeSkipped != "" {
		t.Fatalf("err=%v report=%+v", err, report)
	}
	assertMissing(t, host, "/var/lib/alloy/data")
}
