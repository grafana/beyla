package installer

import (
	"errors"
	"os"
	"syscall"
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
	var owner *fileOwner
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
		owner = ownerOf(info)
	}
	t.undo = append(t.undo, func() error {
		if content == nil {
			return removeIfPresent(path)
		}
		return writeOwnedFileAtomically(path, content, mode, owner)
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

func ownerOf(info os.FileInfo) *fileOwner {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return &fileOwner{uid: int(stat.Uid), gid: int(stat.Gid)}
}
