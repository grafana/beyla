package installer

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func extractArchive(compressed io.Reader, destination string) error {
	decompressed, err := gzip.NewReader(compressed)
	if err != nil {
		return err
	}
	defer decompressed.Close()
	reader := tar.NewReader(decompressed)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := extractEntry(reader, header, destination); err != nil {
			return fmt.Errorf("%s: %w", header.Name, err)
		}
	}
}

func extractEntry(reader io.Reader, header *tar.Header, destination string) error {
	target, err := pathInside(destination, header.Name)
	if err != nil {
		return err
	}
	switch header.Typeflag {
	case tar.TypeDir:
		return makeDirectories(target, header.FileInfo().Mode().Perm())
	case tar.TypeReg:
		return extractFile(reader, target, header.FileInfo().Mode().Perm())
	case tar.TypeSymlink:
		return extractSymlink(target, header.Linkname, destination)
	}
	return fmt.Errorf("unsupported entry type %c", header.Typeflag)
}

func pathInside(directory, name string) (string, error) {
	target := filepath.Join(directory, name)
	if !isInside(directory, target) {
		return "", fmt.Errorf("escapes the destination")
	}
	return target, nil
}

func isInside(directory, path string) bool {
	return path == directory || strings.HasPrefix(path, directory+string(filepath.Separator))
}

func extractFile(reader io.Reader, target string, mode os.FileMode) error {
	if err := makeDirectories(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(file, reader); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Chmod(target, mode)
}

func extractSymlink(link, linkTarget, destination string) error {
	if filepath.IsAbs(linkTarget) {
		return fmt.Errorf("absolute symlink target %s", linkTarget)
	}
	if !isInside(destination, filepath.Join(filepath.Dir(link), linkTarget)) {
		return fmt.Errorf("symlink target escapes the destination")
	}
	if err := makeDirectories(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	return os.Symlink(linkTarget, link)
}
