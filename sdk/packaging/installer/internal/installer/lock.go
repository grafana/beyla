package installer

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func lockHost(host Host, create bool) (func(), error) {
	directory := host.Path("/etc")
	if create {
		if err := makeDirectories(directory, 0o755); err != nil {
			return nil, err
		}
	}
	file, err := os.Open(directory)
	if os.IsNotExist(err) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another install, rollback or uninstall is running on this host")
		}
		return nil, err
	}
	return func() { file.Close() }, nil
}
