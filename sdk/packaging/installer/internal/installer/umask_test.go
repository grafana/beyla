package installer

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func withUmask(t *testing.T, mask int) {
	t.Helper()
	previous := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(previous) })
}

func directoryModes(t *testing.T, root string) map[string]os.FileMode {
	t.Helper()
	modes := map[string]os.FileMode{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() || path == root {
			return err
		}
		info, err := entry.Info()
		modes[path[len(root):]] = info.Mode().Perm()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return modes
}

func TestInstallCreatesTraversableDirectoriesWhateverTheUmask(t *testing.T) {
	withUmask(t, 0o077)
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	modes := directoryModes(t, host.Root)
	if len(modes) < 10 {
		t.Fatalf("only %d directories: %v", len(modes), modes)
	}
	for path, mode := range modes {
		if mode != 0o755 {
			t.Errorf("%s is %v", path, mode)
		}
	}
	info, err := os.Stat(host.Path("/opt/grafana-opentelemetry/1/alloy/alloy"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("%v, %v", info, err)
	}
}

func TestInstallLeavesTheModeOfExistingDirectoriesAlone(t *testing.T) {
	withUmask(t, 0o077)
	host, _ := testHost(t)
	for path, mode := range map[string]os.FileMode{"/etc": 0o750, "/opt": 0o711} {
		if err := os.MkdirAll(host.Path(path), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(host.Path(path), mode); err != nil {
			t.Fatal(err)
		}
	}
	mustInstall(t, host, "1", "one")
	modes := directoryModes(t, host.Root)
	assertEqual(t, modes["/etc"].String(), os.FileMode(0o750).String())
	assertEqual(t, modes["/opt"].String(), os.FileMode(0o711).String())
	assertEqual(t, modes["/etc/opentelemetry"].String(), os.FileMode(0o755).String())
	assertEqual(t, modes["/opt/grafana-opentelemetry"].String(), os.FileMode(0o755).String())
}

func TestExtractionGivesDirectoryEntriesTheirModeWhateverTheUmask(t *testing.T) {
	withUmask(t, 0o077)
	archive := buildArchive(t,
		archiveEntry{name: "open", mode: 0o755, typeflag: tar.TypeDir},
		archiveEntry{name: "restricted", mode: 0o750, typeflag: tar.TypeDir},
		archiveEntry{name: "implied/file", content: "x", mode: 0o644},
	)
	destination := t.TempDir()
	if err := extractArchive(bytes.NewReader(archive), destination); err != nil {
		t.Fatal(err)
	}
	modes := directoryModes(t, destination)
	assertEqual(t, modes["/open"].String(), os.FileMode(0o755).String())
	assertEqual(t, modes["/restricted"].String(), os.FileMode(0o750).String())
	assertEqual(t, modes["/implied"].String(), os.FileMode(0o755).String())
}
