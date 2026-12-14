package installer

import (
	"os"
	"testing"
)

func TestUninstallWorksAfterTheReleaseDirectoryWasLost(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, environmentConfig, "edited\n")
	if err := os.RemoveAll(host.VersionDirectory("1-aaa")); err != nil {
		t.Fatal(err)
	}
	mustUninstall(t, host, false)
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, javaConfig)
	assertMissing(t, host, host.ManifestPath())
	assertEqual(t, readHostFile(t, host, environmentConfig), "edited\n")
}

func TestUninstallWorksAfterTheEtcTreeOfTheReleaseWasLost(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	if err := os.RemoveAll(host.VersionDirectory("1-aaa") + "/etc"); err != nil {
		t.Fatal(err)
	}
	mustUninstall(t, host, true)
	assertMissing(t, host, serviceUnit)
	assertMissing(t, host, environmentConfig)
	assertMissing(t, host, host.ManifestPath())
}

func TestUninstallRemovesTheFilesOfAnEarlierReleaseThatTheCurrentOneNoLongerHas(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	manifest := readManifest(t, host)
	manifest.SharedFileHashes["/etc/opentelemetry/injector/conf.d/gone.conf"] = hashOf([]byte("gone\n"))
	if err := saveManifest(host, manifest); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, host, "/etc/opentelemetry/injector/conf.d/gone.conf", "gone\n")
	mustUninstall(t, host, false)
	assertMissing(t, host, "/etc/opentelemetry/injector/conf.d/gone.conf")
}
