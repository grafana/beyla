package installer

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

var genericExecutable = []byte("\x7fELF generic executable bytes")

func withPayload(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	compressed, err := encodePayload(files)
	if err != nil {
		t.Fatal(err)
	}
	return appendedTo(genericExecutable, compressed)
}

func appendedTo(executable, compressed []byte) []byte {
	return append(append(append([]byte(nil), executable...), compressed...), payloadFooter(compressed)...)
}

func readFrom(t *testing.T, content []byte) (*Payload, int64, error) {
	t.Helper()
	return readPayload(bytes.NewReader(content), int64(len(content)))
}

func mustReadPayload(t *testing.T, content []byte) (*Payload, int64) {
	t.Helper()
	payload, length, err := readFrom(t, content)
	if err != nil {
		t.Fatal(err)
	}
	return payload, length
}

func assertPayloadRejected(t *testing.T, content []byte) {
	t.Helper()
	if payload, _, err := readFrom(t, content); err == nil {
		t.Fatalf("accepted %v", payload)
	}
}

func TestPayloadRoundTrips(t *testing.T) {
	executable := withPayload(t, map[string][]byte{"config.alloy": []byte("a"), "alloy.env": []byte("K=v\n")})
	payload, originalLength := mustReadPayload(t, executable)
	assertEqual(t, string(payload.Files["config.alloy"]), "a")
	assertEqual(t, string(payload.Files["alloy.env"]), "K=v\n")
	assertEqual(t, strings.Join(payload.names(), ","), "alloy.env,config.alloy")
	if originalLength != int64(len(genericExecutable)) {
		t.Fatalf("original length %d", originalLength)
	}
}

func TestExecutableWithoutPayloadIsGeneric(t *testing.T) {
	payload, length := mustReadPayload(t, genericExecutable)
	if payload != nil || length != int64(len(genericExecutable)) {
		t.Fatalf("got %v, %d", payload, length)
	}
}

func TestExecutableSmallerThanTheFooterIsGeneric(t *testing.T) {
	if payload, _ := mustReadPayload(t, []byte("tiny")); payload != nil {
		t.Fatal("found a payload")
	}
}

func TestTruncationThatRemovesTheMagicIsIndistinguishableFromGeneric(t *testing.T) {
	executable := withPayload(t, map[string][]byte{"env.conf": []byte("A=b\n")})
	payload, _ := mustReadPayload(t, executable[:len(executable)-5])
	if payload != nil {
		t.Fatal("found a payload")
	}
}

func TestPayloadWithDamagedContentIsRejected(t *testing.T) {
	executable := withPayload(t, map[string][]byte{"env.conf": []byte("A=b\n")})
	executable[len(genericExecutable)+3] ^= 0xff
	assertPayloadRejected(t, executable)
}

func TestPayloadWithRemovedBytesAndIntactFooterIsRejected(t *testing.T) {
	executable := withPayload(t, map[string][]byte{"env.conf": []byte("A=b\n")})
	damaged := append(append([]byte(nil), executable[:len(genericExecutable)+10]...), executable[len(genericExecutable)+20:]...)
	assertPayloadRejected(t, damaged)
}

func TestPayloadWithAnotherVersionIsRejected(t *testing.T) {
	compressed, _ := encodePayload(map[string][]byte{"env.conf": []byte("A=b\n")})
	footer := encodeFooter(2, uint64(len(compressed)), sha256.Sum256(compressed))
	assertPayloadRejected(t, append(append(append([]byte(nil), genericExecutable...), compressed...), footer...))
}

func TestPayloadLongerThanTheFileIsRejected(t *testing.T) {
	compressed, _ := encodePayload(map[string][]byte{"env.conf": []byte("A=b\n")})
	footer := encodeFooter(payloadVersion, uint64(len(compressed)+1000), sha256.Sum256(compressed))
	assertPayloadRejected(t, append(append([]byte(nil), compressed...), footer...))
}

func TestPayloadOfZeroLengthIsRejected(t *testing.T) {
	footer := encodeFooter(payloadVersion, 0, sha256.Sum256(nil))
	assertPayloadRejected(t, append(append([]byte(nil), genericExecutable...), footer...))
}

func TestPayloadAboveTheCompressedLimitIsRejected(t *testing.T) {
	footer := encodeFooter(payloadVersion, maxCompressedPayload+1, sha256.Sum256(nil))
	assertPayloadRejected(t, append(make([]byte, maxCompressedPayload+100), footer...))
}

func TestPayloadAboveTheDecompressedLimitIsRejected(t *testing.T) {
	archive := buildArchive(t,
		archiveEntry{name: "config.alloy", content: strings.Repeat("a", maxPayloadFile), mode: 0o644},
		archiveEntry{name: "alloy.env", content: strings.Repeat("b", maxPayloadFile), mode: 0o644},
		archiveEntry{name: "env.conf", content: strings.Repeat("c", maxPayloadFile), mode: 0o644},
	)
	assertPayloadRejected(t, appendedTo(genericExecutable, archive))
}

func TestPayloadFileAboveItsLimitIsRejected(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "config.alloy", content: strings.Repeat("a", maxPayloadFile+1), mode: 0o644})
	assertPayloadRejected(t, appendedTo(genericExecutable, archive))
}

func TestPayloadWithDuplicateFilesIsRejected(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "env.conf", content: "A=1\n", mode: 0o644}, archiveEntry{name: "env.conf", content: "A=2\n", mode: 0o644})
	assertPayloadRejected(t, appendedTo(genericExecutable, archive))
}

func TestPayloadWithUnknownOrNestedNamesIsRejected(t *testing.T) {
	for _, name := range []string{"other.conf", "dir/config.alloy", "./config.alloy", "../config.alloy", "/config.alloy"} {
		archive := buildArchive(t, archiveEntry{name: name, content: "x", mode: 0o644})
		assertPayloadRejected(t, appendedTo(genericExecutable, archive))
	}
}

func TestPayloadWithNonRegularEntriesIsRejected(t *testing.T) {
	for _, typeflag := range []byte{tar.TypeDir, tar.TypeSymlink} {
		archive := buildArchive(t, archiveEntry{name: "env.conf", typeflag: typeflag, linkname: "x", mode: 0o755})
		assertPayloadRejected(t, appendedTo(genericExecutable, archive))
	}
}

func TestPayloadWithoutFilesIsRejected(t *testing.T) {
	assertPayloadRejected(t, appendedTo(genericExecutable, buildArchive(t)))
}

func TestPayloadWithANulByteIsRejected(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "config.alloy", content: "a\x00b", mode: 0o644})
	assertPayloadRejected(t, appendedTo(genericExecutable, archive))
}

func TestPayloadIgnoresTheModesOfTheArchive(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "alloy.env", content: "A=b\n", mode: 0o777})
	payload, _ := mustReadPayload(t, appendedTo(genericExecutable, archive))
	assertEqual(t, string(payload.Files["alloy.env"]), "A=b\n")
}

func TestPayloadThatIsNotGzipIsRejected(t *testing.T) {
	assertPayloadRejected(t, appendedTo(genericExecutable, []byte("not gzip at all")))
}

func TestEncodingRefusesUnknownNames(t *testing.T) {
	if _, err := encodePayload(map[string][]byte{"other": []byte("x")}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestEncodingRefusesAnEmptyPayload(t *testing.T) {
	if _, err := encodePayload(nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestPayloadAtTheLimitsIsAccepted(t *testing.T) {
	files := map[string][]byte{
		"config.alloy": bytes.Repeat([]byte("a"), maxPayloadFile),
		"env.conf":     bytes.Repeat([]byte("b"), maxPayloadFile),
	}
	payload, _ := mustReadPayload(t, withPayload(t, files))
	if len(payload.Files["config.alloy"]) != maxPayloadFile || len(payload.Files["env.conf"]) != maxPayloadFile {
		t.Fatal("the files changed")
	}
}

func TestPayloadAboveTheTotalLimitIsRejectedByTheEncoder(t *testing.T) {
	files := map[string][]byte{
		"config.alloy": bytes.Repeat([]byte("a"), maxPayloadFile),
		"env.conf":     bytes.Repeat([]byte("b"), maxPayloadFile),
		"alloy.env":    []byte("A=" + strings.Repeat("c", 10) + "\n"),
	}
	if _, err := encodePayload(files); err == nil {
		t.Fatal("expected an error")
	}
}
