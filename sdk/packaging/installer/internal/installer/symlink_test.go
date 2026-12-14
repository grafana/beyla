package installer

import (
	"os"
	"path/filepath"
	"testing"
)

func directoryNames(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestReplacingTheLinkLeavesNothingElseBehind(t *testing.T) {
	directory := t.TempDir()
	link := filepath.Join(directory, "current")
	for _, target := range []string{"1", "2"} {
		if err := replaceSymlinkAtomically(link, target); err != nil {
			t.Fatal(err)
		}
		got, _ := os.Readlink(link)
		assertEqual(t, got, target)
	}
	assertEqual(t, filepath.Join(directoryNames(t, directory)...), "current")
}

func TestAFailedReplacementCleansUpWhatItCreated(t *testing.T) {
	directory := t.TempDir()
	link := filepath.Join(directory, "current")
	if err := os.MkdirAll(filepath.Join(link, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replaceSymlinkAtomically(link, "1"); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, filepath.Join(directoryNames(t, directory)...), "current")
}

func TestUpgradeAndRollbackLeaveAnAdministratorsCurrentNewAlone(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	notes := host.CurrentLink() + ".new"
	if err := os.WriteFile(notes, []byte("ADMIN NOTES\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustInstall(t, host, "2", "two")
	if err := Rollback(host, nil); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(notes)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, string(content), "ADMIN NOTES\n")
	for _, name := range directoryNames(t, host.PrefixDirectory()) {
		if len(name) > 5 && name[:5] == ".link" {
			t.Fatalf("%s was left behind", name)
		}
	}
}

func TestUninstallLeavesAnAdministratorsCurrentNewAlone(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	notes := host.CurrentLink() + ".new"
	if err := os.WriteFile(notes, []byte("ADMIN NOTES\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustUninstall(t, host, false)
	content, err := os.ReadFile(notes)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, string(content), "ADMIN NOTES\n")
	assertMissing(t, host, host.ManifestPath())
	assertMissing(t, host, host.CurrentLink())
}
