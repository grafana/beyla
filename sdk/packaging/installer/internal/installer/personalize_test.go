package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeExecutable(t *testing.T, content []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer")
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

func configurationDirectory(t *testing.T, files map[string]string) string {
	t.Helper()
	directory := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func personalized(t *testing.T, executable *os.File, files map[string]string) string {
	t.Helper()
	output := filepath.Join(t.TempDir(), "personalized")
	if err := Personalize(executable, configurationDirectory(t, files), output); err != nil {
		t.Fatal(err)
	}
	return output
}

func payloadOf(t *testing.T, path string) (*Payload, int64) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return mustReadPayload(t, content)
}

func TestPersonalizedExecutableCarriesThePayloadAfterTheOriginalBytes(t *testing.T) {
	output := personalized(t, writeExecutable(t, genericExecutable), map[string]string{"alloy.env": "K=v\n", "config.alloy": "a"})
	payload, originalLength := payloadOf(t, output)
	assertEqual(t, string(payload.Files["alloy.env"]), "K=v\n")
	assertEqual(t, string(payload.Files["config.alloy"]), "a")
	content, _ := os.ReadFile(output)
	assertEqual(t, string(content[:originalLength]), string(genericExecutable))
}

func TestPersonalizedExecutableIsPrivate(t *testing.T) {
	output := personalized(t, writeExecutable(t, genericExecutable), map[string]string{"alloy.env": "K=v\n"})
	assertMode(t, output, 0o700)
}

func TestPersonalizingLeavesTheSourceUntouched(t *testing.T) {
	executable := writeExecutable(t, genericExecutable)
	personalized(t, executable, map[string]string{"env.conf": "A=b\n"})
	content, _ := os.ReadFile(executable.Name())
	assertEqual(t, string(content), string(genericExecutable))
}

func TestPersonalizingAgainReplacesThePayload(t *testing.T) {
	first := personalized(t, writeExecutable(t, genericExecutable), map[string]string{"alloy.env": "K=1\n", "env.conf": "A=b\n"})
	second := personalized(t, writeExecutable(t, mustRead(t, first)), map[string]string{"alloy.env": "K=2\n"})
	payload, originalLength := payloadOf(t, second)
	assertEqual(t, string(payload.Files["alloy.env"]), "K=2\n")
	if _, kept := payload.Files["env.conf"]; kept {
		t.Fatal("kept a file of the earlier payload")
	}
	if originalLength != int64(len(genericExecutable)) {
		t.Fatalf("original length %d", originalLength)
	}
}

func TestPersonalizingRefusesToOverwriteAnExistingOutput(t *testing.T) {
	executable := writeExecutable(t, genericExecutable)
	existing := filepath.Join(t.TempDir(), "existing")
	os.WriteFile(existing, []byte("keep"), 0o600)
	if err := Personalize(executable, configurationDirectory(t, map[string]string{"env.conf": "A=b\n"}), existing); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, string(mustRead(t, existing)), "keep")
}

func TestPersonalizingRefusesTheRunningExecutableAsOutput(t *testing.T) {
	executable := writeExecutable(t, genericExecutable)
	if err := Personalize(executable, configurationDirectory(t, map[string]string{"env.conf": "A=b\n"}), executable.Name()); err == nil {
		t.Fatal("expected an error")
	}
	assertEqual(t, string(mustRead(t, executable.Name())), string(genericExecutable))
}

func TestPersonalizingRefusesUnknownFilesInTheDirectory(t *testing.T) {
	output := filepath.Join(t.TempDir(), "out")
	directory := configurationDirectory(t, map[string]string{"env.conf": "A=b\n", "notes.txt": "x"})
	if err := Personalize(writeExecutable(t, genericExecutable), directory, output); err == nil {
		t.Fatal("expected an error")
	}
	assertMissingPath(t, output)
}

func TestPersonalizingRefusesAFileAboveTheLimitWithoutReadingItAll(t *testing.T) {
	directory := configurationDirectory(t, map[string]string{"env.conf": strings.Repeat("a", maxPayloadFile+1)})
	output := filepath.Join(t.TempDir(), "out")
	if err := Personalize(writeExecutable(t, genericExecutable), directory, output); err == nil {
		t.Fatal("expected an error")
	}
	assertMissingPath(t, output)
}

func TestReadingAFileStopsAtTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, make([]byte, maxPayloadFile*3), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(path); err == nil {
		t.Fatal("expected an error")
	}
}

func TestPersonalizingRefusesAnEmptyDirectory(t *testing.T) {
	output := filepath.Join(t.TempDir(), "out")
	if err := Personalize(writeExecutable(t, genericExecutable), t.TempDir(), output); err == nil {
		t.Fatal("expected an error")
	}
	assertMissingPath(t, output)
}

func TestPersonalizingRefusesAMalformedPayloadInTheSource(t *testing.T) {
	broken := withPayload(t, map[string][]byte{"env.conf": []byte("A=b\n")})
	broken[len(genericExecutable)+3] ^= 0xff
	output := filepath.Join(t.TempDir(), "out")
	if err := Personalize(writeExecutable(t, broken), configurationDirectory(t, map[string]string{"env.conf": "A=b\n"}), output); err == nil {
		t.Fatal("expected an error")
	}
	assertMissingPath(t, output)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func assertMissingPath(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists", path)
	}
}
