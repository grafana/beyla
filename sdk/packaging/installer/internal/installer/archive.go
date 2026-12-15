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
	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer root.Close()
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
		if err := extractEntry(reader, header, root); err != nil {
			return fmt.Errorf("%s: %w", header.Name, err)
		}
	}
}

func extractEntry(reader io.Reader, header *tar.Header, root *os.Root) error {
	name := filepath.Clean(header.Name)
	switch header.Typeflag {
	case tar.TypeDir:
		return makeRootDirectories(root, name, header.FileInfo().Mode().Perm())
	case tar.TypeReg:
		return extractFile(reader, root, name, header.FileInfo().Mode().Perm())
	case tar.TypeSymlink:
		return extractSymlink(root, name, header.Linkname)
	}
	return fmt.Errorf("unsupported entry type %c", header.Typeflag)
}

func makeRootDirectories(root *os.Root, name string, mode os.FileMode) error {
	var created []string
	for directory := name; directory != "."; directory = filepath.Dir(directory) {
		if _, err := root.Lstat(directory); err == nil {
			break
		}
		created = append(created, directory)
	}
	if err := root.MkdirAll(name, mode); err != nil {
		return err
	}
	for _, directory := range created {
		if err := root.Chmod(directory, mode); err != nil {
			return err
		}
	}
	return nil
}

func extractFile(reader io.Reader, root *os.Root, name string, mode os.FileMode) error {
	if err := makeRootDirectories(root, filepath.Dir(name), 0o755); err != nil {
		return err
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	return root.Chmod(name, mode)
}

func extractSymlink(root *os.Root, name, linkTarget string) error {
	if filepath.IsAbs(linkTarget) {
		return fmt.Errorf("absolute symlink target %s", linkTarget)
	}
	if resolved := filepath.Join(filepath.Dir(name), linkTarget); resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("symlink target escapes the destination")
	}
	if err := makeRootDirectories(root, filepath.Dir(name), 0o755); err != nil {
		return err
	}
	return root.Symlink(linkTarget, name)
}
