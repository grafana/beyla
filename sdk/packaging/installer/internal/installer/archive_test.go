package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

type archiveEntry struct {
	name     string
	content  string
	mode     int64
	linkname string
	typeflag byte
}

func buildArchive(t *testing.T, entries ...archiveEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressor := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressor)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		header := &tar.Header{Name: entry.name, Mode: entry.mode, Typeflag: typeflag, Linkname: entry.linkname, Size: int64(len(entry.content))}
		if typeflag != tar.TypeReg {
			header.Size = 0
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if typeflag == tar.TypeReg {
			writer.Write([]byte(entry.content))
		}
	}
	writer.Close()
	compressor.Close()
	return buffer.Bytes()
}

func TestExtractionKeepsFileModes(t *testing.T) {
	destination := t.TempDir()
	archive := buildArchive(t, archiveEntry{name: "bin/tool", content: "x", mode: 0o755}, archiveEntry{name: "lib/data", content: "y", mode: 0o644})
	if err := extractArchive(bytes.NewReader(archive), destination); err != nil {
		t.Fatal(err)
	}
	assertMode(t, filepath.Join(destination, "bin/tool"), 0o755)
	assertMode(t, filepath.Join(destination, "lib/data"), 0o644)
}

func TestExtractionRejectsPathsOutsideTheDestination(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "../escape", content: "x", mode: 0o644})
	if err := extractArchive(bytes.NewReader(archive), t.TempDir()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExtractionRejectsSymlinksLeavingTheDestination(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "link", typeflag: tar.TypeSymlink, linkname: "../outside", mode: 0o777})
	if err := extractArchive(bytes.NewReader(archive), t.TempDir()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExtractionRejectsAbsoluteSymlinks(t *testing.T) {
	archive := buildArchive(t, archiveEntry{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd", mode: 0o777})
	if err := extractArchive(bytes.NewReader(archive), t.TempDir()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExtractionKeepsSymlinksInsideTheDestination(t *testing.T) {
	destination := t.TempDir()
	archive := buildArchive(t, archiveEntry{name: "a/real", content: "x", mode: 0o644}, archiveEntry{name: "a/link", typeflag: tar.TypeSymlink, linkname: "real", mode: 0o777})
	if err := extractArchive(bytes.NewReader(archive), destination); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(destination, "a/link")); err != nil || target != "real" {
		t.Fatalf("got %q, %v", target, err)
	}
}

func assertMode(t *testing.T, path string, expected os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != expected {
		t.Fatalf("%s: got %v, want %v", path, info.Mode().Perm(), expected)
	}
}

func TestExtractionCannotWriteThroughASymlinkChainOutOfTheDestination(t *testing.T) {
	parent := t.TempDir()
	destination := filepath.Join(parent, "extraction")
	if err := os.Mkdir(destination, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := buildArchive(t,
		archiveEntry{name: "s", typeflag: tar.TypeSymlink, linkname: ".", mode: 0o777},
		archiveEntry{name: "s/escape", typeflag: tar.TypeSymlink, linkname: "..", mode: 0o777},
		archiveEntry{name: "escape/file", content: "x", mode: 0o644},
	)
	if err := extractArchive(bytes.NewReader(archive), destination); err == nil {
		t.Fatal("expected an error")
	}
	if fileExists(filepath.Join(parent, "file")) {
		t.Fatal("a file was written outside the destination")
	}
}
