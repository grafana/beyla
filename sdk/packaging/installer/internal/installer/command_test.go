package installer

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
)

const testReleaseJSON = `{"revision":"1","id":"1-aaa","architecture":"arm64"}`

func runWithExecutable(t *testing.T, executablePath string, arguments ...string) (string, error) {
	t.Helper()
	previous := selfExecutable
	selfExecutable = executablePath
	t.Cleanup(func() { selfExecutable = previous })
	var output bytes.Buffer
	err := Run(arguments, nil, []byte(testReleaseJSON), &output)
	return output.String(), err
}

func TestPayloadCommandReportsAGenericExecutable(t *testing.T) {
	output, err := runWithExecutable(t, writeExecutable(t, genericExecutable).Name(), "payload")
	if err != nil || !strings.HasPrefix(output, "no payload\n") {
		t.Fatalf("got %q, %v", output, err)
	}
}

func TestPayloadCommandReportsOnlyMetadata(t *testing.T) {
	executable := writeExecutable(t, genericExecutable)
	output := personalized(t, executable, map[string]string{"alloy.env": "SECRET_KEY=hunter2\n", "env.conf": "A=b\n"})
	report, err := runWithExecutable(t, output, "payload")
	if err != nil || !strings.Contains(report, "alloy.env env.conf") || strings.Contains(report, "hunter2") {
		t.Fatalf("got %q, %v", report, err)
	}
	if !strings.Contains(report, "bytes compressed") {
		t.Fatalf("no compressed size in %q", report)
	}
}

func TestPayloadCommandFailsOnADamagedPayload(t *testing.T) {
	broken := withPayload(t, map[string][]byte{"env.conf": []byte("A=b\n")})
	broken[len(genericExecutable)+3] ^= 0xff
	if _, err := runWithExecutable(t, writeExecutable(t, broken).Name(), "payload"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestPersonalizeCommandCreatesAPersonalizedExecutable(t *testing.T) {
	executable := writeExecutable(t, genericExecutable)
	directory := configurationDirectory(t, map[string]string{"env.conf": "A=b\n"})
	output := t.TempDir() + "/out"
	if _, err := runWithExecutable(t, executable.Name(), "personalize", "--from", directory, "--output", output); err != nil {
		t.Fatal(err)
	}
	payload, _ := payloadOf(t, output)
	assertEqual(t, string(payload.Files["env.conf"]), "A=b\n")
}

func TestPersonalizeCommandNeedsBothFlags(t *testing.T) {
	if _, err := runWithExecutable(t, writeExecutable(t, genericExecutable).Name(), "personalize", "--from", t.TempDir()); err == nil {
		t.Fatal("expected an error")
	}
}

func installCommand(t *testing.T, executablePath, root string, extra ...string) (string, error) {
	t.Helper()
	previous := selfExecutable
	selfExecutable = executablePath
	t.Cleanup(func() { selfExecutable = previous })
	release := fmt.Sprintf(`{"revision":"1","id":"1-aaa","architecture":%q}`, runtime.GOARCH)
	var output bytes.Buffer
	err := Run(append([]string{"install", "--root", root}, extra...), testArchive(t, "one"), []byte(release), &output)
	return output.String(), err
}

func TestInstallCommandAppliesThePayloadOfTheRunningExecutable(t *testing.T) {
	root := t.TempDir()
	output := personalized(t, writeExecutable(t, genericExecutable), map[string]string{"alloy.env": secretLine, "config.alloy": "provisioned\n"})
	report, err := installCommand(t, output, root)
	if err != nil {
		t.Fatal(err)
	}
	host := Host{Root: root, Prefix: DefaultPrefix}
	assertEqual(t, readHostFile(t, host, alloyEnvPath), secretLine)
	assertEqual(t, readHostFile(t, host, configAlloyPath), "provisioned\n")
	if strings.Contains(report, "glc_synthetic_secret_value") {
		t.Fatalf("the output shows a secret: %q", report)
	}
}

func TestInstallCommandOfAGenericExecutableProvisionsNothing(t *testing.T) {
	root := t.TempDir()
	if _, err := installCommand(t, writeExecutable(t, genericExecutable).Name(), root); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, Host{Root: root}, alloyEnvPath)
}

func TestInstallCommandWithADamagedPayloadChangesNothing(t *testing.T) {
	root := t.TempDir()
	broken := withPayload(t, map[string][]byte{"env.conf": []byte("A=b\n")})
	broken[len(genericExecutable)+3] ^= 0xff
	if _, err := installCommand(t, writeExecutable(t, broken).Name(), root); err == nil {
		t.Fatal("expected an error")
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("left %d entries", len(entries))
	}
}

func TestInstallCommandWarnsAboutAReadablePersonalizedExecutable(t *testing.T) {
	root := t.TempDir()
	output := personalized(t, writeExecutable(t, genericExecutable), map[string]string{"alloy.env": secretLine})
	os.Chmod(output, 0o755)
	report, err := installCommand(t, output, root)
	if err != nil || !strings.Contains(report, "credentials") {
		t.Fatalf("got %q, %v", report, err)
	}
}

func TestPayloadCommandReportsTheCompressedSizeOfThePayload(t *testing.T) {
	output := personalized(t, writeExecutable(t, genericExecutable), map[string]string{"env.conf": "A=b\n"})
	compressed, err := encodePayload(map[string][]byte{"env.conf": []byte("A=b\n")})
	if err != nil {
		t.Fatal(err)
	}
	report, err := runWithExecutable(t, output, "payload")
	if err != nil || !strings.Contains(report, fmt.Sprintf("%d bytes compressed", len(compressed))) {
		t.Fatalf("got %q, %v", report, err)
	}
}

func TestPrefixAcceptsOnlyCharactersTheHostFilesCanHold(t *testing.T) {
	for _, prefix := range []string{DefaultPrefix, "/opt/my-app_1.2+x", "/usr/lib/Grafana", "/a"} {
		if err := validatePrefix(prefix); err != nil {
			t.Errorf("%q: %v", prefix, err)
		}
	}
	for _, prefix := range []string{
		"", "relative/path", "/", "//",
		"/opt/my installer", "/opt/tab\tbed", "/opt/new\nline", "/opt/foo:bar",
		"/opt/'quoted'", `/opt/"quoted"`, `/opt/back\slash`, "/opt/50%", "/opt/$HOME",
		"/opt/a;b", "/opt/a|b", "/opt/a&b", "/opt/\x00nul", "/opt/caf\u00e9",
		"/opt/missing/../../tmp/gotel", "/opt/./gotel", "/opt//gotel", "/opt/gotel/", "/opt/..",
	} {
		if err := validatePrefix(prefix); err == nil {
			t.Errorf("%q was accepted", prefix)
		}
	}
}

func TestInstallRejectsAnUnsupportedPrefixBeforeChangingTheHost(t *testing.T) {
	root := t.TempDir()
	_, err := installCommand(t, writeExecutable(t, genericExecutable).Name(), root, "--prefix", "/opt/my installer")
	if err == nil || !strings.Contains(err.Error(), "use only letters, digits") {
		t.Fatalf("got %v", err)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("the host was changed: %v, %v", entries, readErr)
	}
}

func TestStartIsRejectedForAStagingRootBeforeChangingIt(t *testing.T) {
	root := t.TempDir()
	_, err := installCommand(t, writeExecutable(t, genericExecutable).Name(), root, "--start")
	if err == nil || !strings.Contains(err.Error(), "--start") {
		t.Fatalf("got %v", err)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("the root was changed: %v, %v", entries, readErr)
	}
}
