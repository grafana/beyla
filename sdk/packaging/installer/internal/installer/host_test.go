package installer

import (
	"os"
	"path/filepath"
	"testing"
)

func resolved(t *testing.T, path string) string {
	t.Helper()
	result, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func newHostFor(t *testing.T, root string) Host {
	t.Helper()
	host, err := NewHost(root, DefaultPrefix)
	if err != nil {
		t.Fatalf("%q: %v", root, err)
	}
	return host
}

func usesTheLiveSystem(host Host) bool {
	_, live := host.System.(LinuxSystem)
	return live
}

func TestEveryNameOfTheLiveRootUsesTheLiveSystem(t *testing.T) {
	link := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink("/", link); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"/", "/.", "//", "/./", "/usr/..", "/usr/../.", link, link + "/."} {
		host := newHostFor(t, root)
		if !usesTheLiveSystem(host) || host.Root != "/" {
			t.Errorf("%q: root %q, live system %v", root, host.Root, usesTheLiveSystem(host))
		}
	}
}

func TestARelativeNameOfTheLiveRootUsesTheLiveSystem(t *testing.T) {
	t.Chdir("/usr")
	for _, root := range []string{"..", "../", "../usr/.."} {
		if host := newHostFor(t, root); !usesTheLiveSystem(host) || host.Root != "/" {
			t.Errorf("%q: root %q, live system %v", root, host.Root, usesTheLiveSystem(host))
		}
	}
}

func TestAStagingDirectoryDoesNotUseTheLiveSystem(t *testing.T) {
	directory := t.TempDir()
	host := newHostFor(t, directory+"/./")
	if usesTheLiveSystem(host) || host.Root != resolved(t, directory) {
		t.Fatalf("root %q, live system %v", host.Root, usesTheLiveSystem(host))
	}
}

func TestAStagingDirectoryThatDoesNotExistYetIsAccepted(t *testing.T) {
	missing := filepath.Join(resolved(t, t.TempDir()), "image", "root")
	host := newHostFor(t, missing+"/.")
	if usesTheLiveSystem(host) || host.Root != missing {
		t.Fatalf("root %q, live system %v", host.Root, usesTheLiveSystem(host))
	}
}

func TestParentReferencesFollowSymlinksBeforeTheyAreCollapsed(t *testing.T) {
	base := resolved(t, t.TempDir())
	if err := os.MkdirAll(filepath.Join(base, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "a", "b"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	host := newHostFor(t, base+"/link/..")
	if host.Root != filepath.Join(base, "a") {
		t.Fatalf("got %q, want %q", host.Root, filepath.Join(base, "a"))
	}
}

func TestAMissingDirectoryBehindAParentReferenceIsRefused(t *testing.T) {
	base := resolved(t, t.TempDir())
	if err := os.MkdirAll(filepath.Join(base, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "a", "b"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHost(base+"/link/../missing", DefaultPrefix); err == nil {
		t.Fatal("expected an error")
	}
}

func TestARootThatCannotBeResolvedIsRefusedNotGuessed(t *testing.T) {
	base := t.TempDir()
	loop := filepath.Join(base, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"", loop, filepath.Join(file, "inside")} {
		if _, err := NewHost(root, DefaultPrefix); err == nil {
			t.Errorf("%q was accepted", root)
		}
	}
}
