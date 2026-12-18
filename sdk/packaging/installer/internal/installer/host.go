package installer

import (
	"path/filepath"
	"runtime"
)

const DefaultPrefix = "/opt/grafana-opentelemetry"

type Host struct {
	Root         string
	Prefix       string
	Architecture string
	System       System
}

var hostRoot = "/"

func NewHost(prefix string) Host {
	host := Host{Root: hostRoot, Prefix: prefix, Architecture: runtime.GOARCH, System: NoSystem{}}
	if hostRoot == "/" {
		host.System = LinuxSystem{}
	}
	return host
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
