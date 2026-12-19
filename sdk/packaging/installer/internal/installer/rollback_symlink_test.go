package installer

import (
	"os"
	"path/filepath"
	"testing"
)

func assertStillALinkTo(t *testing.T, host Host, path, target string) {
	t.Helper()
	got, err := os.Readlink(host.Path(path))
	if err != nil {
		t.Fatalf("%s is no longer a symbolic link: %v", path, err)
	}
	assertEqual(t, got, target)
}

func symlinkedByTheAdministrator(t *testing.T, host Host, path, content string) string {
	t.Helper()
	target := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(host.Path(path)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(host.Path(path)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, host.Path(path)); err != nil {
		t.Fatal(err)
	}
	return target
}

func TestAFailedUpgradeRestoresASymlinkedConfigurationFileAsALink(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1", "one")
	target := symlinkedByTheAdministrator(t, host, "/etc/grafana-opentelemetry/config.alloy", "administrator's configuration\n")
	system.reloadFails = 1
	if err := Install(host, testRelease("2"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertStillALinkTo(t, host, "/etc/grafana-opentelemetry/config.alloy", target)
	content, _ := os.ReadFile(target)
	assertEqual(t, string(content), "administrator's configuration\n")
}

func TestAFailedUpgradeRestoresASymlinkedPreloadFileAsALink(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1", "one")
	content := readHostFile(t, host, "/etc/ld.so.preload")
	target := symlinkedByTheAdministrator(t, host, "/etc/ld.so.preload", content)
	system.reloadFails = 1
	if err := Install(host, testRelease("2"), testArchive(t, "two"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertStillALinkTo(t, host, "/etc/ld.so.preload", target)
}

func TestAFailedFirstInstallRestoresADanglingSymlinkAsALink(t *testing.T) {
	host, system := testHost(t)
	missing := filepath.Join(t.TempDir(), "missing")
	if err := os.MkdirAll(host.Path("/etc/grafana-opentelemetry"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(missing, host.Path("/etc/grafana-opentelemetry/env.conf")); err != nil {
		t.Fatal(err)
	}
	system.reloadFails = 1
	if err := Install(host, testRelease("1"), testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
	assertStillALinkTo(t, host, "/etc/grafana-opentelemetry/env.conf", missing)
}
