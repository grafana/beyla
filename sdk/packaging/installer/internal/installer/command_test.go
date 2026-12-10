package installer

import (
	"bytes"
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
