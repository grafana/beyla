package installer

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
)

const DefaultPrefix = "/opt/grafana-opentelemetry"

type Host struct {
	Root         string
	Prefix       string
	Architecture string
	System       System
}

func NewHost(root, prefix string) (Host, error) {
	canonical, err := canonicalRoot(root)
	if err != nil {
		return Host{}, err
	}
	host := Host{Root: canonical, Prefix: prefix, Architecture: runtime.GOARCH, System: NoSystem{}}
	if canonical == "/" {
		host.System = LinuxSystem{}
	}
	return host, nil
}

func canonicalRoot(root string) (string, error) {
	if root == "" {
		return "", fmt.Errorf("root must not be empty")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err == nil {
		return filepath.Abs(resolved)
	}
	if errors.Is(err, fs.ErrNotExist) && !hasParentReference(root) {
		return filepath.Abs(root)
	}
	return "", fmt.Errorf("root %q: %w", root, err)
}

func hasParentReference(path string) bool {
	for _, element := range strings.Split(path, string(filepath.Separator)) {
		if element == ".." {
			return true
		}
	}
	return false
}

func (h Host) Path(absolute string) string {
	return filepath.Join(h.Root, absolute)
}

func (h Host) PrefixDirectory() string {
	return h.Path(h.Prefix)
}

func (h Host) VersionDirectory(id string) string {
	return filepath.Join(h.PrefixDirectory(), id)
}

func (h Host) CurrentLink() string {
	return filepath.Join(h.PrefixDirectory(), "current")
}

func (h Host) ManifestPath() string {
	return filepath.Join(h.PrefixDirectory(), "manifest.json")
}

func (h Host) PreloadFile() string {
	return h.Path("/etc/ld.so.preload")
}

func (h Host) InjectorLibraryPath() string {
	return filepath.Join(h.Prefix, "current", "injector", "libotelinject.so")
}

func (h Host) ReleasePath(id string) string {
	return filepath.Join(h.Prefix, id)
}
