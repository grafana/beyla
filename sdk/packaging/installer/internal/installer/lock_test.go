package installer

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

func concurrentInstalls(t *testing.T, host Host, count int) []error {
	t.Helper()
	errs := make([]error, count)
	var group sync.WaitGroup
	for index := 0; index < count; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			id := fmt.Sprint(index + 1)
			errs[index] = Install(host, testRelease(id), testArchive(t, id), InstallOptions{Force: true})
		}()
	}
	group.Wait()
	return errs
}

func assertConsistentInstallation(t *testing.T, host Host) {
	t.Helper()
	manifest, err := loadManifest(host)
	if err != nil {
		t.Fatal(err)
	}
	target, err := os.Readlink(host.CurrentLink())
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Current.ID != target {
		t.Fatalf("the manifest says %q is current, the link points at %q", manifest.Current.ID, target)
	}
	entries, err := os.ReadDir(host.PrefixDirectory())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name != "current" && name != "manifest.json" && !manifest.owns(name) {
			t.Fatalf("%s is not recorded in the manifest %v", name, manifest.Releases)
		}
	}
	for _, id := range manifest.Releases {
		if !fileExists(host.VersionDirectory(id)) {
			t.Fatalf("release %s is recorded but missing", id)
		}
	}
}

func TestOverlappingOperationsLeaveAConsistentInstallation(t *testing.T) {
	for round := 0; round < 20; round++ {
		host := Host{Root: t.TempDir(), Prefix: DefaultPrefix, Architecture: "arm64", System: NoSystem{}}
		var succeeded int
		for _, err := range concurrentInstalls(t, host, 6) {
			switch {
			case err == nil:
				succeeded++
			case !strings.Contains(err.Error(), "another install, rollback or uninstall is running"):
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if succeeded == 0 {
			t.Fatalf("round %d: nothing succeeded", round)
		}
		assertConsistentInstallation(t, host)
	}
}

func TestOperationsRefuseToRunWhileAnotherHoldsTheHost(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	unlock, err := lockHost(host, false)
	if err != nil {
		t.Fatal(err)
	}
	const running = "another install, rollback or uninstall is running"
	if err := installError(t, host, "2"); err == nil || !strings.Contains(err.Error(), running) {
		t.Fatalf("install: %v", err)
	}
	if err := Rollback(host, nil); err == nil || !strings.Contains(err.Error(), running) {
		t.Fatalf("rollback: %v", err)
	}
	if _, err := Uninstall(host, false); err == nil || !strings.Contains(err.Error(), running) {
		t.Fatalf("uninstall: %v", err)
	}
	assertMissing(t, host, host.VersionDirectory("2"))
	unlock()
	mustInstall(t, host, "2", "two")
	mustUninstall(t, host, false)
}

func TestTheHostIsUnlockedAfterAFailedOperation(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, serviceUnit, "ADMIN UNIT\n")
	if err := installError(t, host, "1"); err == nil {
		t.Fatal("expected an error")
	}
	unlock, err := lockHost(host, false)
	if err != nil {
		t.Fatalf("the host stayed locked: %v", err)
	}
	unlock()
}

func TestUninstallingOnAnEmptyRootDoesNotCreateIt(t *testing.T) {
	host, _ := testHost(t)
	if _, err := Uninstall(host, false); err == nil {
		t.Fatal("expected an error")
	}
	assertMissing(t, host, "/etc")
}
