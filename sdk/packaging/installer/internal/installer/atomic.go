package installer

import (
	"os"
	"path/filepath"
)

func makeDirectories(path string, mode os.FileMode) error {
	var created []string
	for directory := path; !fileExists(directory); directory = filepath.Dir(directory) {
		created = append(created, directory)
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	for _, directory := range created {
		if err := os.Chmod(directory, mode); err != nil {
			return err
		}
	}
	return nil
}

type fileOwner struct {
	uid, gid int
}

func writeFileAtomically(path string, content []byte, mode os.FileMode) error {
	return writeOwnedFileAtomically(path, content, mode, nil)
}

func writeOwnedFileAtomically(path string, content []byte, mode os.FileMode, owner *fileOwner) error {
	if err := makeDirectories(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if owner != nil {
		if err := os.Chown(temporary.Name(), owner.uid, owner.gid); err != nil {
			return err
		}
	}
	if err := os.Chmod(temporary.Name(), mode); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

func replaceSymlinkAtomically(link, target string) error {
	staging, err := os.MkdirTemp(filepath.Dir(link), ".link-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	staged := filepath.Join(staging, filepath.Base(link))
	if err := os.Symlink(target, staged); err != nil {
		return err
	}
	return os.Rename(staged, link)
}

func readFileIfPresent(path string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return content, err
}
