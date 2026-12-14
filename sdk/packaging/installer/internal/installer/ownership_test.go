package installer

import (
	"os"
	"strings"
	"testing"
)

const (
	serviceUnit  = "/etc/systemd/system/alloy.service"
	javaConfig   = "/etc/opentelemetry/injector/conf.d/java.conf"
	preloadEntry = "/etc/ld.so.preload"
)

func hostWithPrefix(host Host, prefix string) Host {
	host.Prefix = prefix
	return host
}

func installError(t *testing.T, host Host, id string) error {
	t.Helper()
	return Install(host, testRelease(id), testArchive(t, id), InstallOptions{})
}

func TestInstallRefusesToOverwriteAnExistingServiceUnit(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, serviceUnit, "ADMIN UNIT\n")
	err := installError(t, host, "1")
	if err == nil || !strings.Contains(err.Error(), serviceUnit) {
		t.Fatalf("got %v", err)
	}
	assertEqual(t, readHostFile(t, host, serviceUnit), "ADMIN UNIT\n")
	assertMissing(t, host, preloadEntry)
	assertMissing(t, host, host.ManifestPath())
	assertMissing(t, host, host.VersionDirectory("1"))
}

func TestInstallRefusesAnotherPrefixAndLeavesTheFirstInstallationWorking(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	other := hostWithPrefix(host, "/opt/other")
	err := installError(t, other, "1")
	if err == nil || !strings.Contains(err.Error(), "only one installation per host") {
		t.Fatalf("got %v", err)
	}
	assertEqual(t, readHostFile(t, host, preloadEntry), host.InjectorLibraryPath()+"\n")
	if !strings.Contains(readHostFile(t, host, javaConfig), host.ReleasePath("1")) {
		t.Fatal("the configuration of the first installation changed")
	}
	assertMissing(t, other, other.ManifestPath())
}

func TestUninstallOfAnotherPrefixLeavesTheInstallationAlone(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	if _, err := Uninstall(hostWithPrefix(host, "/opt/other"), false); err == nil {
		t.Fatal("expected an error")
	}
	if !fileExists(host.Path(serviceUnit)) || !fileExists(host.Path(javaConfig)) || !fileExists(host.ManifestPath()) {
		t.Fatal("the installation was touched")
	}
}

func TestTheManifestAloneDoesNotProveOwnershipOfASharedFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	writeHostFile(t, host, serviceUnit, "ADMIN UNIT\n")
	err := installError(t, host, "2")
	if err == nil || !strings.Contains(err.Error(), serviceUnit) {
		t.Fatalf("got %v", err)
	}
	assertEqual(t, readHostFile(t, host, serviceUnit), "ADMIN UNIT\n")
	assertMissing(t, host, host.VersionDirectory("2"))
	target, _ := os.Readlink(host.CurrentLink())
	assertEqual(t, target, "1")
}

func TestUninstallKeepsASharedFileThatIsNotTheOneItWrote(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	writeHostFile(t, host, javaConfig, "ADMIN CONFIG\n")
	report, err := Uninstall(host, false)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, strings.Join(report.KeptForeignFiles, " "), javaConfig)
	assertEqual(t, readHostFile(t, host, javaConfig), "ADMIN CONFIG\n")
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, preloadEntry)
	assertMissing(t, host, host.ManifestPath())
}

func TestInstallRefusesAStrayPreloadEntryOfAnotherInstallation(t *testing.T) {
	host, _ := testHost(t)
	stray := "/opt/gone/current/injector/libotelinject.so"
	writeHostFile(t, host, preloadEntry, "/lib/other.so\n"+stray+"\n")
	err := installError(t, host, "1")
	if err == nil || !strings.Contains(err.Error(), stray) {
		t.Fatalf("got %v", err)
	}
	assertEqual(t, readHostFile(t, host, preloadEntry), "/lib/other.so\n"+stray+"\n")
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, host.ManifestPath())
}

func TestInstallCompletesAfterTheInstallationDirectoryWasLost(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1", "one")
	if err := os.RemoveAll(host.PrefixDirectory()); err != nil {
		t.Fatal(err)
	}
	mustInstall(t, host, "1", "one")
	assertEqual(t, readHostFile(t, host, preloadEntry), host.InjectorLibraryPath()+"\n")
	mustUninstall(t, host, false)
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, preloadEntry)
}

func TestUninstallLeavesAServiceWhoseUnitIsNotOursRunningAndEnabled(t *testing.T) {
	host, system := testHost(t)
	if err := Install(host, testRelease("1"), testArchive(t, "one"), InstallOptions{Start: true}); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, host, serviceUnit, "ADMIN UNIT\n")
	report, err := Uninstall(host, false)
	if err != nil {
		t.Fatal(err)
	}
	if system.stopped != 0 || system.disabled != 0 || !system.active || !system.enabled {
		t.Fatalf("stopped=%d disabled=%d active=%v enabled=%v", system.stopped, system.disabled, system.active, system.enabled)
	}
	if !report.ServiceLeftAlone {
		t.Fatal("the service was not reported")
	}
	assertEqual(t, readHostFile(t, host, serviceUnit), "ADMIN UNIT\n")
}

func TestUninstallLeavesAServiceWithoutAUnitOfOursAlone(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1", "one")
	system.active = true
	if err := os.Remove(host.Path(serviceUnit)); err != nil {
		t.Fatal(err)
	}
	report, err := Uninstall(host, false)
	if err != nil || system.stopped != 0 || !report.ServiceLeftAlone {
		t.Fatalf("err=%v stopped=%d report=%+v", err, system.stopped, report)
	}
}
