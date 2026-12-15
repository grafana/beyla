package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUninstallRefusesAnUntrustedPrefixBeforeChangingAnything(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.untrustedLocation = true
	if _, err := Uninstall(host, false); err == nil || !strings.Contains(err.Error(), "is not trusted") {
		t.Fatalf("got %v", err)
	}
	if !fileExists(host.ManifestPath()) || !fileExists(host.CurrentLink()) || system.stopped != 0 {
		t.Fatal("uninstall changed an untrusted installation")
	}
}

func TestAManifestNamingAReleaseOutsideThePrefixIsNotTrusted(t *testing.T) {
	for name, edit := range map[string]func(*Manifest){
		"releases": func(m *Manifest) { m.Releases = append(m.Releases, "../victim") },
		"previous": func(m *Manifest) { m.Previous = ReleaseRef{ID: "../victim"} },
		"current":  func(m *Manifest) { m.Current = ReleaseRef{ID: "../../victim"} },
	} {
		t.Run(name, func(t *testing.T) {
			host, _ := testHost(t)
			mustInstall(t, host, "1-aaa", "one")
			victim := filepath.Join(host.PrefixDirectory(), "..", "victim")
			writeHostFile(t, host, filepath.Join(host.Prefix, "..", "victim", "data"), "keep")
			manifest := readManifest(t, host)
			edit(&manifest)
			if err := saveManifest(host, manifest); err != nil {
				t.Fatal(err)
			}
			if _, err := Uninstall(host, false); err == nil || !strings.Contains(err.Error(), "not a valid release id") {
				t.Fatalf("got %v", err)
			}
			if !fileExists(filepath.Join(victim, "data")) {
				t.Fatal("a directory outside the prefix was removed")
			}
			if err := installError(t, host, "2-bbb"); err == nil {
				t.Fatal("install trusted the manifest")
			}
		})
	}
}

func TestUninstallDoesNotStopAServiceUnitThatIsALink(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	copyPath := host.Path("/srv/alloy.service")
	writeHostFile(t, host, "/srv/alloy.service", readHostFile(t, host, serviceUnit))
	replaceWithLink(t, host, serviceUnit, copyPath)
	report, err := Uninstall(host, false)
	if err != nil {
		t.Fatal(err)
	}
	assertStillALink(t, host, serviceUnit, copyPath)
	if system.stopped != 0 || system.disabled != 0 || !report.ServiceLeftAlone {
		t.Fatalf("stopped=%d disabled=%d report=%+v", system.stopped, system.disabled, report)
	}
}

func linkPreloadFile(t *testing.T, host Host, content string) string {
	t.Helper()
	target := host.Path("/srv/preload")
	writeHostFile(t, host, "/srv/preload", content)
	replaceWithLink(t, host, "/etc/ld.so.preload", target)
	return target
}

func TestInstallLeavesALinkedPreloadFileAlone(t *testing.T) {
	host, _ := testHost(t)
	target := linkPreloadFile(t, host, "/usr/lib/other.so\n")
	err := installError(t, host, "1-aaa")
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("got %v", err)
	}
	assertStillALink(t, host, "/etc/ld.so.preload", target)
	assertEqual(t, readHostFile(t, host, "/srv/preload"), "/usr/lib/other.so\n")
	assertMissing(t, host, host.Prefix)
}

func TestUninstallLeavesALinkedPreloadFileAlone(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	entries := readHostFile(t, host, "/etc/ld.so.preload")
	target := linkPreloadFile(t, host, entries)
	if _, err := Uninstall(host, false); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("got %v", err)
	}
	assertStillALink(t, host, "/etc/ld.so.preload", target)
	assertEqual(t, readHostFile(t, host, "/srv/preload"), entries)
	if !fileExists(host.ManifestPath()) || !fileExists(host.CurrentLink()) {
		t.Fatal("the installation was dismantled")
	}
}

func TestAPrefixMayNotOverlapWhatTheInstallerManages(t *testing.T) {
	for _, prefix := range []string{
		"/etc", "/etc/grafana-opentelemetry", "/etc/grafana-opentelemetry/x", "/etc/systemd/system", "/etc/systemd/system/x",
		"/etc/systemd", "/var/lib/alloy", "/var/lib/alloy/x", "/var/lib/private", "/var/lib/private/alloy/x",
	} {
		if err := validatePrefix(prefix); err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Errorf("%s: got %v", prefix, err)
		}
	}
	for _, prefix := range []string{"/var/lib/alloyx", "/etc/grafana-opentelemetry-extra", "/opt/alloy", "/usr/lib/systemd-extra"} {
		if err := validatePrefix(prefix); err != nil {
			t.Errorf("%s: %v", prefix, err)
		}
	}
}

func TestPurgeKeepsTheStateOfAServiceThatIsNotTheInstallers(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/var/lib/alloy/data", "live")
	writeHostFile(t, host, serviceUnit, "ADMIN UNIT\n")
	report, err := Uninstall(host, true)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, "/var/lib/alloy/data"), "live")
	if !strings.Contains(report.PurgeSkipped, "/var/lib/alloy") {
		t.Fatalf("got %+v", report)
	}
}

func TestPurgeRemovesTheStateOfTheInstallersService(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/var/lib/alloy/data", "state")
	report, err := Uninstall(host, true)
	if err != nil || report.PurgeSkipped != "" {
		t.Fatalf("%+v, %v", report, err)
	}
	assertMissing(t, host, "/var/lib/alloy")
}

func TestLoadedFragmentPathNamesOnlyALoadedUnit(t *testing.T) {
	assertEqual(t, loadedFragmentPath("LoadState=loaded\nFragmentPath=/usr/lib/systemd/system/alloy.service\n"), "/usr/lib/systemd/system/alloy.service")
	assertEqual(t, loadedFragmentPath("LoadState=not-found\nFragmentPath=\n"), "")
	assertEqual(t, loadedFragmentPath("LoadState=masked\nFragmentPath=/dev/null\n"), "")
	assertEqual(t, loadedFragmentPath(""), "")
}

func TestInstallRefusesAServiceSystemdLoadsFromElsewhere(t *testing.T) {
	host, system := testHost(t)
	system.loadedUnit = "/usr/lib/systemd/system/alloy.service"
	err := installError(t, host, "1-aaa")
	if err == nil || !strings.Contains(err.Error(), "/usr/lib/systemd/system/alloy.service") {
		t.Fatalf("got %v", err)
	}
	assertMissing(t, host, host.Prefix)
}

func TestInstallUpgradesItsOwnUnitWhateverSystemdReports(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.loadedUnit = host.Path(serviceUnit)
	mustInstall(t, host, "2-bbb", "two")
}

func TestAFailedUninstallNeverLeavesAPreloadEntryForAMissingLibrary(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.stopFails = true
	if _, err := Uninstall(host, false); err == nil {
		t.Fatal("expected an error")
	}
	preload, _ := os.ReadFile(host.PreloadFile())
	if containsPreloadEntry(string(preload), host.InjectorLibraryPath()) && !fileExists(host.Path(host.InjectorLibraryPath())) {
		t.Fatal("the preload entry points at a library that is gone")
	}
	system.stopFails = false
	mustUninstall(t, host, false)
	assertMissing(t, host, host.Prefix)
}
