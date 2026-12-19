package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func interruptedAfterExtraction(t *testing.T, host Host, id, marker string) {
	t.Helper()
	manifest := readManifest(t, host)
	if _, _, err := ensureVersionDirectory(host, manifest, testRelease(id), testArchive(t, marker)); err != nil {
		t.Fatal(err)
	}
}

func interruptedDuringExtraction(t *testing.T, host Host, id string) {
	t.Helper()
	manifest := readManifest(t, host)
	if _, err := recordReleaseIntent(host, manifest, id); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, host, DefaultPrefix+"/.extract-123456/partial", "x")
}

func interruptedDuringActivation(t *testing.T, host Host, id, marker string) {
	t.Helper()
	interruptedAfterExtraction(t, host, id, marker)
	manifest := readManifest(t, host)
	configuration, err := releaseConfiguration(host, id)
	if err != nil {
		t.Fatal(err)
	}
	discarded := manifest.withHashesCopied()
	if err := writeConfiguration(host, configuration, &discarded, nil); err != nil {
		t.Fatal(err)
	}
}

func prefixEntries(t *testing.T, host Host) []string {
	t.Helper()
	entries, err := os.ReadDir(host.PrefixDirectory())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestRetryAfterAnInterruptedExtractionOfAFirstInstall(t *testing.T) {
	host, _ := testHost(t)
	interruptedDuringExtraction(t, host, "1-aaa")
	if err := installError(t, host, "1-aaa"); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readManifest(t, host).Current.ID, "1-aaa")
	for _, name := range prefixEntries(t, host) {
		if name == ".extract-123456" {
			t.Fatal("the leftover extraction directory was kept")
		}
	}
}

func TestRetryAfterAnInterruptedExtractionOfAnUpgrade(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	interruptedDuringExtraction(t, host, "2-bbb")
	mustInstall(t, host, "2-bbb", "two")
	assertMissing(t, host, DefaultPrefix+"/.extract-123456")
}

func TestRetryAfterAReleaseWasPublishedButNotRecordedOnAFirstInstall(t *testing.T) {
	host, _ := testHost(t)
	interruptedAfterExtraction(t, host, "1-aaa", "one")
	if err := installError(t, host, "1-aaa"); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readManifest(t, host).Current.ID, "1-aaa")
}

func TestRetryAfterAReleaseWasPublishedButNotRecordedOnAnUpgrade(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	interruptedAfterExtraction(t, host, "2-bbb", "two")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readManifest(t, host).Current.ID, "2-bbb")
}

func TestAnOrphanedReleaseIsPrunedByTheNextInstallOfAnotherRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	interruptedAfterExtraction(t, host, "2-bbb", "two")
	mustInstall(t, host, "3-ccc", "three")
	assertMissing(t, host, host.VersionDirectory("2-bbb"))
	if readManifest(t, host).owns("2-bbb") {
		t.Fatal("the orphan is still recorded")
	}
}

func TestRetryingTheSameReleaseAfterAnInterruptedActivationCompletes(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	interruptedDuringActivation(t, host, "2-bbb", "two")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readManifest(t, host).Current.ID, "2-bbb")
	if !strings.Contains(readHostFile(t, host, serviceUnit), host.ReleasePath("2-bbb")) {
		t.Fatal("the unit does not point at the retried release")
	}
}

func TestTheSweepNeedsAnEstablishedPrefix(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, DefaultPrefix+"/.extract-123456/user-file", "keep")
	if err := installError(t, host, "1-aaa"); err == nil {
		t.Fatal("expected a refusal")
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/.extract-123456/user-file"), "keep")
}

func TestTheSweepOnlyRemovesInstallerExtractionDirectories(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	outside := t.TempDir()
	writeHostFile(t, host, DefaultPrefix+"/.extract-notdigits/keep", "x")
	writeHostFile(t, host, DefaultPrefix+"/.extract-1", "a file")
	writeHostFile(t, host, DefaultPrefix+"/other-dir/keep", "x")
	if err := os.WriteFile(filepath.Join(outside, "target"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, host.Path(DefaultPrefix+"/.extract-2")); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, host, DefaultPrefix+"/.extract-3/partial", "gone")
	mustInstall(t, host, "2-bbb", "two")
	for _, path := range []string{"/.extract-notdigits/keep", "/.extract-1", "/other-dir/keep"} {
		if !fileExists(host.Path(DefaultPrefix + path)) {
			t.Errorf("%s was removed", path)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "target")); err != nil {
		t.Fatal("the target of a symlink was removed")
	}
	if !fileExists(host.Path(DefaultPrefix + "/.extract-2")) {
		t.Fatal("the symlink was removed")
	}
	assertMissing(t, host, DefaultPrefix+"/.extract-3")
}

func TestUninstallRemovesTheTraceOfAnInterruptedFirstInstall(t *testing.T) {
	host, _ := testHost(t)
	interruptedDuringExtraction(t, host, "1-aaa")
	mustUninstall(t, host, false)
	assertMissing(t, host, host.PrefixDirectory())
}

func TestAFailedFirstInstallForgetsTheRecordedRelease(t *testing.T) {
	host, system := testHost(t)
	system.reloadFails = 1
	if err := installError(t, host, "1-aaa"); err == nil {
		t.Fatal("expected a failure")
	}
	assertMissing(t, host, host.ManifestPath())
	assertMissing(t, host, host.VersionDirectory("1-aaa"))
}

func TestAFailedUpgradeForgetsTheRecordedRelease(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.reloadFails = 1
	if err := installError(t, host, "2-bbb"); err == nil {
		t.Fatal("expected a failure")
	}
	manifest := readManifest(t, host)
	if manifest.owns("2-bbb") || manifest.Current.ID != "1-aaa" {
		t.Fatalf("got %+v", manifest)
	}
	assertMissing(t, host, host.VersionDirectory("2-bbb"))
}

func TestAFailedExtractionForgetsTheRecordedRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	if err := Install(host, testRelease("2-bbb"), []byte("not an archive"), InstallOptions{}); err == nil {
		t.Fatal("expected a failure")
	}
	if readManifest(t, host).owns("2-bbb") {
		t.Fatal("the release is still recorded")
	}
}

func TestRemovingInterruptedExtractionsRequiresTheManifestOfTheInstaller(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, DefaultPrefix+"/.extract-123456/user-file", "keep")
	if err := removeInterruptedExtractions(host); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/.extract-123456/user-file"), "keep")
}

func interruptedAfterActivation(t *testing.T, host Host) {
	t.Helper()
	interruptedAfterExtraction(t, host, "1-aaa", "one")
	if err := replaceSymlinkAtomically(host.CurrentLink(), "1-aaa"); err != nil {
		t.Fatal(err)
	}
	if err := addPreloadEntry(host); err != nil {
		t.Fatal(err)
	}
}

func TestUninstallRefusesAFirstInstallInterruptedAfterItWasActivated(t *testing.T) {
	host, _ := testHost(t)
	interruptedAfterActivation(t, host)
	_, err := Uninstall(host, true)
	if err == nil || !strings.Contains(err.Error(), "run the same install again") {
		t.Fatalf("got %v", err)
	}
	if !fileExists(host.CurrentLink()) || !fileExists(host.VersionDirectory("1-aaa")) || !fileExists(host.PreloadFile()) {
		t.Fatal("uninstall removed part of an activated installation")
	}
}

func TestUninstallRefusesWhenOnlyTheCurrentLinkOrOnlyThePreloadEntryRemains(t *testing.T) {
	for _, partial := range []string{"current", "preload"} {
		host, _ := testHost(t)
		interruptedAfterExtraction(t, host, "1-aaa", "one")
		if partial == "current" {
			if err := replaceSymlinkAtomically(host.CurrentLink(), "1-aaa"); err != nil {
				t.Fatal(err)
			}
		} else if err := addPreloadEntry(host); err != nil {
			t.Fatal(err)
		}
		if _, err := Uninstall(host, false); err == nil {
			t.Errorf("%s: uninstall went on", partial)
		}
	}
}

func TestTheInterruptedInstallCanBeCompletedAndThenUninstalled(t *testing.T) {
	host, _ := testHost(t)
	interruptedAfterActivation(t, host)
	mustInstall(t, host, "1-aaa", "one")
	mustUninstall(t, host, false)
	assertMissing(t, host, host.PrefixDirectory())
	assertMissing(t, host, host.PreloadFile())
}
