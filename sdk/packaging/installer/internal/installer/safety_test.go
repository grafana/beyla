package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type hostSnapshot map[string]string

func snapshotHost(t *testing.T, host Host) hostSnapshot {
	t.Helper()
	snapshot := hostSnapshot{}
	filepath.WalkDir(host.Root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(path)
			snapshot[path] = "-> " + target
		} else if !entry.IsDir() {
			content, _ := os.ReadFile(path)
			snapshot[path] = string(content)
		}
		return nil
	})
	return snapshot
}

func assertHostUnchanged(t *testing.T, host Host, before hostSnapshot) {
	t.Helper()
	after := snapshotHost(t, host)
	for path, content := range before {
		if got, ok := after[path]; !ok || got != content {
			t.Errorf("%s changed", path)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s was left behind", path)
		}
	}
}

func TestInstallRefusesAPrefixHoldingUnrelatedFiles(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, DefaultPrefix+"/precious/data", "keep")
	if err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/precious/data"), "keep")
}

func TestInstallRefusesAnUnsafeReleaseID(t *testing.T) {
	host, _ := testHost(t)
	for _, id := range []string{"..", "current", "a/b", ".hidden", "manifest.json"} {
		if err := Install(host, testRelease(id), testArchive(t, "one"), InstallOptions{}); err == nil {
			t.Errorf("accepted %q", id)
		}
	}
}

func TestInstallDoesNotAdoptAnUnownedReleaseDirectory(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, DefaultPrefix+"/2-bbb/user-file", "keep")
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/2-bbb/user-file"), "keep")
}

func TestUpgradeLeavesUnrelatedDirectoriesInThePrefixAlone(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, DefaultPrefix+"/precious/data", "keep")
	mustInstall(t, host, "2-bbb", "two")
	mustInstall(t, host, "3-ccc", "three")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/precious/data"), "keep")
}

func TestUninstallRemovesOnlyWhatTheInstallerOwns(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	writeHostFile(t, host, DefaultPrefix+"/precious/data", "keep")
	mustUninstall(t, host, true)
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/precious/data"), "keep")
	assertMissing(t, host, DefaultPrefix+"/2-bbb")
	assertMissing(t, host, DefaultPrefix+"/manifest.json")
	assertMissing(t, host, DefaultPrefix+"/current")
}

func TestUninstallRemovesTheEmptyPrefixDirectory(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustUninstall(t, host, false)
	assertMissing(t, host, DefaultPrefix)
}

func TestPurgeRemovesTheAlloyState(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/var/lib/private/alloy/data/wal", "state")
	mustUninstall(t, host, true)
	assertMissing(t, host, "/var/lib/private/alloy")
}

func TestFailedReloadDuringInstallLeavesNothingBehind(t *testing.T) {
	host, system := testHost(t)
	writeHostFile(t, host, "/etc/ld.so.preload", "/lib/foreign.so\n")
	before := snapshotHost(t, host)
	system.reloadFails = 1
	if err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestFailedReloadDuringUpgradeRestoresTheInstalledRelease(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/etc/grafana-opentelemetry/env.conf", "edited\n")
	before := snapshotHost(t, host)
	system.reloadFails = 1
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestFailedRestartDuringUpgradeRestoresAndRestartsTheOldRelease(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	before := snapshotHost(t, host)
	system.active = true
	system.restartFails = 1
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
	if system.restarted != 2 {
		t.Fatalf("restarted %d times, want the failed restart and the recovery", system.restarted)
	}
}

func TestFailedPreloadUpdateDuringUpgradeRestoresTheInstalledRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	if err := os.Remove(host.PreloadFile()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(host.PreloadFile(), 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshotHost(t, host)
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestFailedRollbackKeepsTheCurrentRelease(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	before := snapshotHost(t, host)
	system.reloadFails = 1
	if err := Rollback(host, nil); err == nil {
		t.Fatal("expected an error")
	}
	assertHostUnchanged(t, host, before)
}

func TestUpgradeKeepsAReleaseThatProcessesStillUse(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustInstall(t, host, "3-ccc", "three")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/1-aaa/alloy/alloy"), "one")
}

func TestAReleaseIsRemovedOnceNothingUsesIt(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	mustInstall(t, host, "3-ccc", "three")
	system.inUse = nil
	mustInstall(t, host, "4-ddd", "four")
	assertMissing(t, host, DefaultPrefix+"/1-aaa")
}

func TestUninstallKeepsReleasesThatProcessesStillUse(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	report, err := Uninstall(host, true)
	retained := report.RetainedReleases
	if err != nil || len(retained) != 1 || retained[0] != "1-aaa" {
		t.Fatalf("got %v, %v", retained, err)
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/1-aaa/alloy/alloy"), "one")
}

func TestUninstallAfterRetainingReleasesCleansThemUp(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	Uninstall(host, true)
	system.inUse = nil
	mustUninstall(t, host, true)
	assertMissing(t, host, DefaultPrefix)
}

func TestUninstallKeepsRetainedReleasesWhileTheyAreStillInUse(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.inUse = map[string]bool{host.ReleasePath("1-aaa"): true}
	Uninstall(host, true)
	report, err := Uninstall(host, true)
	retained := report.RetainedReleases
	if err != nil || len(retained) != 1 {
		t.Fatalf("got %v, %v", retained, err)
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/1-aaa/alloy/alloy"), "one")
}

func TestExtractionNeverTouchesAPredictablePartialDirectory(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, DefaultPrefix+"/2-bbb.partial/user-file", "keep")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/2-bbb.partial/user-file"), "keep")
}

func TestExtractionLeavesNoTemporaryDirectoryBehind(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	entries, _ := os.ReadDir(host.PrefixDirectory())
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".extract-") {
			t.Fatalf("left %s", entry.Name())
		}
	}
}

func TestFailedExtractionLeavesNoTemporaryDirectoryBehind(t *testing.T) {
	host, _ := testHost(t)
	if err := Install(host, testRelease("1-aaa"), []byte("not an archive"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	entries, _ := os.ReadDir(host.PrefixDirectory())
	if len(entries) != 0 {
		t.Fatalf("left %d entries", len(entries))
	}
}

func TestExtractedReleaseIsWorldReadable(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	info, err := os.Stat(host.VersionDirectory("1-aaa"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("got %v, %v", info, err)
	}
}

func TestFailedInstallKeepsAndRecordsANewReleaseThatProcessesAlreadyUse(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.reloadFails = 1
	system.inUse = map[string]bool{host.ReleasePath("2-bbb"): true}
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/2-bbb/alloy/alloy"), "two")
	system.inUse = nil
	mustInstall(t, host, "3-ccc", "three")
	mustInstall(t, host, "4-ddd", "four")
	assertMissing(t, host, DefaultPrefix+"/2-bbb")
}

func TestFailedRecoveryKeepsAndRecordsTheNewRelease(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.reloadFails = 2
	if err := Install(host, testRelease("2-bbb"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/2-bbb/alloy/alloy"), "two")
	manifest, err := loadManifest(host)
	if err != nil || !manifest.owns("2-bbb") {
		t.Fatalf("got %v, %v", manifest, err)
	}
}

func TestFailedFirstInstallWithFailedRecoveryCanBeUninstalled(t *testing.T) {
	host, system := testHost(t)
	system.reloadFails = 2
	if err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	mustUninstall(t, host, true)
	assertMissing(t, host, DefaultPrefix)
}

func TestConfigurationPointsAtTheReleaseDirectoryNotAtCurrent(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	for _, path := range []string{"/etc/opentelemetry/injector/conf.d/python.conf", "/etc/systemd/system/alloy.service"} {
		content := readHostFile(t, host, path)
		if strings.Contains(content, "/current/") || !strings.Contains(content, DefaultPrefix+"/1-aaa/") {
			t.Errorf("%s: %s", path, content)
		}
	}
}
