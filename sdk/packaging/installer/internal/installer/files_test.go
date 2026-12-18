package installer

import (
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
)

func installedFiles(t *testing.T, host Host) []string {
	t.Helper()
	files, err := InstalledFiles(host)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func assertListed(t *testing.T, files []string, path string) {
	t.Helper()
	if !slices.Contains(files, path) {
		t.Fatalf("%s is not listed in %v", path, files)
	}
}

func assertNotListed(t *testing.T, files []string, path string) {
	t.Helper()
	if slices.Contains(files, path) {
		t.Fatalf("%s is listed", path)
	}
}

func TestFilesListTheReleaseFiles(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	files := installedFiles(t, host)
	assertListed(t, files, DefaultPrefix+"/1-aaa/alloy/alloy")
	assertListed(t, files, DefaultPrefix+"/1-aaa/injector/libotelinject.so")
}

func TestFilesListTheManifestAndTheCurrentLink(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	files := installedFiles(t, host)
	assertListed(t, files, DefaultPrefix+"/manifest.json")
	assertListed(t, files, DefaultPrefix+"/current")
}

func TestFilesListTheConfigurationFiles(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	files := installedFiles(t, host)
	assertListed(t, files, "/etc/grafana-opentelemetry/env.conf")
	assertListed(t, files, "/etc/opentelemetry/injector/conf.d/java.conf")
	assertListed(t, files, "/etc/systemd/system/alloy.service")
}

func TestFilesDoNotListThePreloadFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	assertNotListed(t, installedFiles(t, host), "/etc/ld.so.preload")
}

func TestFilesListEveryInstalledRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	files := installedFiles(t, host)
	assertListed(t, files, DefaultPrefix+"/1-aaa/alloy/alloy")
	assertListed(t, files, DefaultPrefix+"/2-bbb/alloy/alloy")
}

func TestFilesDoNotListReleasesThatWereRemoved(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	mustInstall(t, host, "2-bbb", "two")
	mustInstall(t, host, "3-ccc", "three")
	assertNotListed(t, installedFiles(t, host), DefaultPrefix+"/1-aaa/alloy/alloy")
}

func TestFilesListTheNewDefaultWrittenBesideAnEditedFile(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	writeHostFile(t, host, "/etc/grafana-opentelemetry/env.conf", "edited\n")
	mustInstall(t, host, "2-bbb", "two")
	assertListed(t, installedFiles(t, host), "/etc/grafana-opentelemetry/env.conf.new")
}

func TestFilesAreSortedAndRelativeToTheHostRoot(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	files := installedFiles(t, host)
	if !sort.StringsAreSorted(files) {
		t.Fatal("not sorted")
	}
	for _, file := range files {
		if strings.HasPrefix(file, host.Root) {
			t.Fatalf("%s contains the root", file)
		}
	}
}

func TestFilesRefuseWhenNothingIsInstalled(t *testing.T) {
	host, _ := testHost(t)
	if _, err := InstalledFiles(host); err == nil {
		t.Fatal("expected an error")
	}
}

func TestFilesListWhatTheManifestOwnsEvenIfTheCurrentReleaseNoLongerHasIt(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	manifest := readManifest(t, host)
	manifest.SharedFileHashes["/etc/opentelemetry/injector/conf.d/gone.conf"] = hashOf([]byte("gone\n"))
	if err := saveManifest(host, manifest); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, host, "/etc/opentelemetry/injector/conf.d/gone.conf", "gone\n")
	assertListed(t, installedFiles(t, host), "/etc/opentelemetry/injector/conf.d/gone.conf")
}

func TestFilesDoNotNeedTheEtcTreeOfTheCurrentRelease(t *testing.T) {
	host, _ := testHost(t)
	mustInstall(t, host, "1-aaa", "one")
	if err := os.RemoveAll(host.VersionDirectory("1-aaa") + "/etc"); err != nil {
		t.Fatal(err)
	}
	assertListed(t, installedFiles(t, host), serviceUnit)
}
