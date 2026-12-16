package installer

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestReleaseInUseFollowsASymlinkedPrefix(t *testing.T) {
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(real, "prefix", "1-aaa"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "prefix"), filepath.Join(real, "link")); err != nil {
		t.Fatal(err)
	}
	process := exec.Command("sh", "-c", "sleep 30; :", filepath.Join(real, "prefix", "1-aaa", "alloy"))
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { process.Process.Kill(); process.Wait() }()
	if !(LinuxSystem{}).ReleaseInUse(filepath.Join(real, "link", "1-aaa")) {
		t.Fatal("a release used through its resolved path was reported unused")
	}
	if (LinuxSystem{}).ReleaseInUse(filepath.Join(real, "prefix", "2-bbb")) {
		t.Fatal("another release was reported used")
	}
}
