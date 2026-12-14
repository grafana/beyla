package installer

import (
	"errors"
	"os"
)

type transaction struct {
	undo []func() error
}

func (t *transaction) rollback() error {
	var failures []error
	for index := len(t.undo) - 1; index >= 0; index-- {
		failures = append(failures, t.undo[index]())
	}
	t.undo = nil
	return errors.Join(failures...)
}

func (t *transaction) preserveFile(path string) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		t.preserveSymlink(path)
		return nil
	}
	content, err := readFileIfPresent(path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	t.undo = append(t.undo, func() error {
		if content == nil {
			return removeIfPresent(path)
		}
		return writeFileAtomically(path, content, mode)
	})
	return nil
}

func (t *transaction) preserveSymlink(path string) {
	target, err := os.Readlink(path)
	t.undo = append(t.undo, func() error {
		if err != nil {
			return removeIfPresent(path)
		}
		return replaceSymlinkAtomically(path, target)
	})
}
