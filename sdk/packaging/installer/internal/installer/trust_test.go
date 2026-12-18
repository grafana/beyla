package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func trustedTree(t *testing.T) (trustedPath, string) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"a": 0o755, "a/b": 0o755, "g": 0o775, "o": 0o777, "t": 0o1777, "w": 0o777} {
		if err := os.MkdirAll(filepath.Join(base, name), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"link": "a/b", "absolute": "/a", "w/link": "../a/b", "s": "a/b", "loop": "loop"} {
		if err := os.Symlink(target, filepath.Join(base, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return trustedPath{root: base, owner: uint32(os.Getuid())}, base
}

func TestTrustedPathsAreAccepted(t *testing.T) {
	trust, _ := trustedTree(t)
	for _, path := range []string{"/", "/a", "/a/b", "/a/b/new/deeper", "/new", "/link/x", "/absolute/b", "/s/../g/x"} {
		if err := trust.require(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestDirectoriesOthersCanWriteAreRefused(t *testing.T) {
	trust, base := trustedTree(t)
	for _, path := range []string{"/g", "/g/x", "/o/x", "/t/x", "/w/new"} {
		err := trust.require(path)
		if err == nil || !strings.Contains(err.Error(), "can be written by users other than its owner") {
			t.Errorf("%s: %v", path, err)
		}
	}
	err := trust.require("/g/x")
	if err == nil || !strings.Contains(err.Error(), filepath.Join(base, "g")) {
		t.Errorf("the directory is not named: %v", err)
	}
}

func TestDirectoriesOfAnotherOwnerAreRefused(t *testing.T) {
	trust, _ := trustedTree(t)
	trust.owner++
	for _, path := range []string{"/", "/a", "/new"} {
		err := trust.require(path)
		if err == nil || !strings.Contains(err.Error(), "not owned by root") {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestASymlinkBelowADirectoryOthersCanWriteIsRefused(t *testing.T) {
	trust, _ := trustedTree(t)
	if err := trust.require("/w/link/x"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestParentReferencesAreFollowedAfterSymlinks(t *testing.T) {
	trust, _ := trustedTree(t)
	if err := trust.require("/s/.."); err != nil {
		t.Fatal(err)
	}
	if err := trust.require("/s/../g/x"); err != nil {
		t.Fatalf("/s/.. is /a, whose g does not exist: %v", err)
	}
	if err := trust.require("/s/../../g/x"); err == nil {
		t.Fatal("/s/../.. is the root, whose g others can write")
	}
}

func TestSymlinkLoopsAndFilesOnThePathAreRefused(t *testing.T) {
	trust, _ := trustedTree(t)
	for _, path := range []string{"/loop/x", "/file/x"} {
		if err := trust.require(path); err == nil {
			t.Errorf("%s was accepted", path)
		}
	}
}

func TestTheLiveSystemRequiresALocationOnlyRootCanWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the directories of a test run as root are root's")
	}
	system := LinuxSystem{}
	if err := system.RequireTrustedLocation("/usr/lib/grafana-opentelemetry-test-that-does-not-exist"); err != nil {
		t.Errorf("below /usr/lib: %v", err)
	}
	for _, path := range []string{"/tmp/grafana", filepath.Join(t.TempDir(), "prefix")} {
		if err := system.RequireTrustedLocation(path); err == nil {
			t.Errorf("%s was accepted", path)
		}
	}
}

func TestInstallRefusesAnUntrustedPrefixBeforeChangingAnything(t *testing.T) {
	host, system := testHost(t)
	system.untrustedLocation = true
	err := installError(t, host, "1")
	if err == nil || !strings.Contains(err.Error(), "is not trusted") {
		t.Fatalf("got %v", err)
	}
	assertMissing(t, host, host.Prefix)
	assertMissing(t, host, "/etc/systemd")
}

func TestRollbackRefusesAnUntrustedPrefix(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1", "one")
	mustInstall(t, host, "2", "two")
	system.untrustedLocation = true
	if err := Rollback(host, nil); err == nil || !strings.Contains(err.Error(), "is not trusted") {
		t.Fatalf("got %v", err)
	}
	target, _ := os.Readlink(host.CurrentLink())
	assertEqual(t, target, "2")
}
