package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maximumSymlinks = 40

type trustedPath struct {
	root  string
	owner uint32
}

func (t trustedPath) require(path string) error {
	if err := t.requireDirectory(t.root); err != nil {
		return err
	}
	current, followed := t.root, 0
	pending := pathElements(path)
	for len(pending) > 0 {
		element := pending[0]
		pending = pending[1:]
		switch element {
		case ".":
			continue
		case "..":
			if current != t.root {
				current = filepath.Dir(current)
			}
			continue
		}
		next := filepath.Join(current, element)
		info, err := os.Lstat(next)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			followed++
			if followed > maximumSymlinks {
				return fmt.Errorf("%s: too many symbolic links", path)
			}
			if err := t.requireOwner(next, info); err != nil {
				return err
			}
			target, err := os.Readlink(next)
			if err != nil {
				return err
			}
			if filepath.IsAbs(target) {
				current = t.root
			}
			pending = append(pathElements(target), pending...)
		case info.IsDir():
			if err := t.requireDirectory(next); err != nil {
				return err
			}
			current = next
		default:
			return fmt.Errorf("%s is not a directory", next)
		}
	}
	return nil
}

func pathElements(path string) []string {
	var elements []string
	for _, element := range strings.Split(path, string(filepath.Separator)) {
		if element != "" {
			elements = append(elements, element)
		}
	}
	return elements
}

func (t trustedPath) requireDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if err := t.requireOwner(path, info); err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be written by users other than its owner (mode %04o); anyone who can write there could replace the injector library that every process loads: use a prefix below directories that only root can write", path, info.Mode().Perm())
	}
	return nil
}

func (t trustedPath) requireOwner(path string, info os.FileInfo) error {
	status, ok := info.Sys().(*syscall.Stat_t)
	if !ok || status.Uid != t.owner {
		return fmt.Errorf("%s is not owned by root; anyone who owns a directory on the path of the prefix could replace the injector library that every process loads: use a prefix below directories that only root can write", path)
	}
	return nil
}
