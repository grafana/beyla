package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recordingSystem struct {
	NoSystem
	packages     []string
	active       bool
	restarted    int
	stopped      int
	reloaded     int
	reloadFails  int
	restartFails int
	inUse        map[string]bool

	enabled       bool
	enableFails   bool
	startFails    bool
	stopFails     bool
	started       int
	enabledCount  int
	disabled      int
	validateFails bool
	validations   []validation

	untrustedLocation bool
	loadedUnit        string
}

type validation struct {
	binary     string
	config     string
	hideOutput bool
}

func (s *recordingSystem) RequireTrustedLocation(path string) error {
	if s.untrustedLocation {
		return fmt.Errorf("%s is not trusted", path)
	}
	return nil
}

func (s *recordingSystem) AlloyIsEnabled() bool { return s.enabled }

func (s *recordingSystem) LoadedAlloyUnit() string { return s.loadedUnit }

func (s *recordingSystem) EnableAlloy() error {
	if s.enableFails {
		return fmt.Errorf("enable failed")
	}
	s.enabled = true
	s.enabledCount++
	return nil
}

func (s *recordingSystem) DisableAlloy() error {
	s.enabled = false
	s.disabled++
	return nil
}

func (s *recordingSystem) StartAlloy() error {
	if s.startFails {
		return fmt.Errorf("start failed")
	}
	s.active = true
	s.started++
	return nil
}

func (s *recordingSystem) ValidateAlloyConfig(binary, config string, hideOutput bool) error {
	s.validations = append(s.validations, validation{binary, config, hideOutput})
	if s.validateFails {
		return fmt.Errorf("validation failed")
	}
	return nil
}

func (s *recordingSystem) ReloadServiceManager() error {
	s.reloaded++
	if s.reloadFails > 0 {
		s.reloadFails--
		return fmt.Errorf("reload failed")
	}
	return nil
}

func (s *recordingSystem) ReleaseInUse(directory string) bool { return s.inUse[directory] }

func (s *recordingSystem) InstalledPackages() []string { return s.packages }
func (s *recordingSystem) AlloyIsActive() bool         { return s.active }
func (s *recordingSystem) RestartAlloy() error {
	s.restarted++
	if s.restartFails > 0 {
		s.restartFails--
		return fmt.Errorf("restart failed")
	}
	return nil
}
func (s *recordingSystem) StopAlloy() error {
	s.stopped++
	if s.stopFails {
		return fmt.Errorf("stop failed")
	}
	return nil
}

func testRelease(id string) Release {
	return Release{Revision: strings.SplitN(id, "-", 2)[0], ID: id, Architecture: "arm64"}
}

func testArchive(t *testing.T, marker string) []byte {
	return buildArchive(t,
		archiveEntry{name: "injector/libotelinject.so", content: marker, mode: 0o755},
		archiveEntry{name: "agents/java/opentelemetry-javaagent.jar", content: marker, mode: 0o644},
		archiveEntry{name: "alloy/alloy", content: marker, mode: 0o755},
		archiveEntry{name: "etc/grafana-opentelemetry/env.conf", content: "OTEL_EXPORTER_OTLP_ENDPOINT=default-" + marker + "\n", mode: 0o644},
		archiveEntry{name: "etc/grafana-opentelemetry/config.alloy", content: "default-config-" + marker + "\n", mode: 0o644},
		archiveEntry{name: "etc/opentelemetry/injector/conf.d/grafana-opentelemetry.conf", content: "all_auto_instrumentation_agents_env_path=/etc/grafana-opentelemetry/env.conf\n", mode: 0o644},
	)
}

func testHost(t *testing.T) (Host, *recordingSystem) {
	system := &recordingSystem{}
	return Host{Root: t.TempDir(), Prefix: DefaultPrefix, Architecture: "arm64", System: system}, system
}

func mustInstall(t *testing.T, host Host, id, marker string) {
	t.Helper()
	if err := Install(host, testRelease(id), testArchive(t, marker), InstallOptions{}); err != nil {
		t.Fatal(err)
	}
}

func mustUninstall(t *testing.T, host Host, purge bool) {
	t.Helper()
	if _, err := Uninstall(host, purge); err != nil {
		t.Fatal(err)
	}
}

func readHostFile(t *testing.T, host Host, path string) string {
	t.Helper()
	content, err := os.ReadFile(host.Path(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestInstallExtractsTheReleaseIntoItsOwnDirectory(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/1-aaa/alloy/alloy"), "one")
}

func TestInstallPointsCurrentAtTheRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	target, err := os.Readlink(host.CurrentLink())
	if err != nil || target != "1-aaa" {
		t.Fatalf("got %q, %v", target, err)
	}
}

func TestInstallAddsTheInjectorToThePreloadFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	assertEqual(t, readHostFile(t, host, "/etc/ld.so.preload"), host.InjectorLibraryPath()+"\n")
}

func TestInstallKeepsForeignPreloadEntries(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, "/etc/ld.so.preload", "/lib/foreign.so\n")
	mustInstall(t, host, "1-aaa", "one")
	assertEqual(t, readHostFile(t, host, "/etc/ld.so.preload"), "/lib/foreign.so\n"+host.InjectorLibraryPath()+"\n")
}

func TestInstallRendersTheAgentConfigurationWithThePrefix(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	content := readHostFile(t, host, "/etc/opentelemetry/injector/conf.d/java.conf")
	if !strings.Contains(content, "jvm_auto_instrumentation_agent_path="+DefaultPrefix+"/1-aaa/agents/java/opentelemetry-javaagent.jar") {
		t.Fatalf("unexpected drop-in: %s", content)
	}
}

func TestInstallRendersTheServiceWithThePrefix(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	content := readHostFile(t, host, "/etc/systemd/system/alloy.service")
	if !strings.Contains(content, "ExecStart="+DefaultPrefix+"/1-aaa/alloy/alloy run") {
		t.Fatalf("unexpected unit: %s", content)
	}
}

func TestInstallKeepsAnEditedConfigurationFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/etc/grafana-opentelemetry/env.conf", "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readHostFile(t, host, "/etc/grafana-opentelemetry/env.conf"), "edited\n")
}

func TestInstallRefusesWhenPackagesAreInstalled(t *testing.T) {
	host, system := testHost(t)
	system.packages = []string{"alloy"}
	if err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestInstallRefusesAnotherArchitecture(t *testing.T) {
	host, _ := testHost(t)
	release := testRelease("1-aaa")
	release.Architecture = "amd64"
	if err := Install(host, release, testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestInstallRestartsAlloyWhenItWasRunning(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.active = true
	mustInstall(t, host, "2-bbb", "two")
	if system.restarted != 1 {
		t.Fatalf("restarted %d times", system.restarted)
	}
}

func TestUninstallRemovesEverythingWeInstalled(t *testing.T) {
	host, _ := testHost(t)
	writeHostFile(t, host, "/etc/ld.so.preload", "/lib/foreign.so\n")
	mustInstall(t, host, "1-aaa", "one")
	mustUninstall(t, host, true)
	assertEqual(t, readHostFile(t, host, "/etc/ld.so.preload"), "/lib/foreign.so\n")
	assertNothingLeftExcept(t, host, "/etc/ld.so.preload")
}

func TestUninstallKeepsEditedConfigurationUnlessPurging(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/etc/grafana-opentelemetry/env.conf", "edited\n")
	mustUninstall(t, host, false)
	assertEqual(t, readHostFile(t, host, "/etc/grafana-opentelemetry/env.conf"), "edited\n")
}

func TestUninstallStopsARunningAlloy(t *testing.T) {
	host, system := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	system.active = true
	mustUninstall(t, host, false)
	if system.stopped != 1 {
		t.Fatalf("stopped %d times", system.stopped)
	}
}

func TestUninstallRemovesUnmodifiedConfiguration(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustUninstall(t, host, false)
	assertNothingLeftExcept(t, host, "")
}

func TestUpgradeKeepsThePreviousReleaseAndRemovesOlderOnes(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	mustInstall(t, host, "3-ccc", "three")
	assertMissing(t, host, DefaultPrefix+"/1-aaa")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/2-bbb/alloy/alloy"), "two")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/3-ccc/alloy/alloy"), "three")
}

func TestUpgradeSwitchesCurrentToTheNewRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/current/alloy/alloy"), "two")
}

func TestUpgradeUpdatesUnmodifiedConfigurationFiles(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readHostFile(t, host, "/etc/grafana-opentelemetry/env.conf"), "OTEL_EXPORTER_OTLP_ENDPOINT=default-two\n")
}

func TestUpgradeWritesTheNewDefaultBesideAnEditedConfigurationFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/etc/grafana-opentelemetry/env.conf", "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	assertEqual(t, readHostFile(t, host, "/etc/grafana-opentelemetry/env.conf"), "edited\n")
	assertEqual(t, readHostFile(t, host, "/etc/grafana-opentelemetry/env.conf.new"), "OTEL_EXPORTER_OTLP_ENDPOINT=default-two\n")
}

func TestInstallingTheSameReleaseAgainKeepsNoPreviousRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "1-aaa", "one")
	if err := Rollback(host, nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestRollbackPointsCurrentAtThePreviousRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	if err := Rollback(host, nil); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/current/alloy/alloy"), "one")
}

func TestRollbackCanBeUndoneByRollingBackAgain(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	Rollback(host, nil)
	if err := Rollback(host, nil); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/current/alloy/alloy"), "two")
}

func TestRollbackRefusesWithoutAPreviousRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	if err := Rollback(host, nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestDowngradeIsRefusedWithoutForce(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "2-bbb", "two")
	if err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestDowngradeIsAllowedWithForce(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "2-bbb", "two")
	if err := Install(host, testRelease("1-aaa"), testArchive(t, "one"), InstallOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readHostFile(t, host, DefaultPrefix+"/current/alloy/alloy"), "one")
}

func TestUninstallRefusesWhenNothingIsInstalled(t *testing.T) {
	host, _ := testHost(t)
	if _, err := Uninstall(host, false); err == nil {
		t.Fatal("expected an error")
	}
}

func assertMissing(t *testing.T, host Host, path string) {
	t.Helper()
	if _, err := os.Lstat(host.Path(path)); !os.IsNotExist(err) {
		t.Fatalf("%s exists", path)
	}
}

func writeHostFile(t *testing.T, host Host, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(host.Path(path)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host.Path(path), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertNothingLeftExcept(t *testing.T, host Host, kept string) {
	t.Helper()
	var leftovers []string
	filepath.WalkDir(host.Root, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && path != host.Path(kept) {
			leftovers = append(leftovers, path)
		}
		return nil
	})
	if len(leftovers) > 0 {
		t.Fatal(fmt.Sprint("left behind: ", leftovers))
	}
}
