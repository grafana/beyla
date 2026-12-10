package installer

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var replacedPackages = []string{
	"alloy",
	"opentelemetry-injector",
	"grafana-opentelemetry",
	"grafana-opentelemetry-bundle",
	"grafana-otel-dotnet-autoinstrumentation",
	"grafana-otel-java-autoinstrumentation",
	"grafana-otel-nodejs-autoinstrumentation",
	"grafana-otel-python-autoinstrumentation",
	"grafana-otel-ruby-autoinstrumentation",
}

type System interface {
	RequireRoot() error
	InstalledPackages() []string
	ReloadServiceManager() error
	AlloyIsActive() bool
	StopAlloy() error
	RestartAlloy() error
	ReleaseInUse(directory string) bool
}

type NoSystem struct{}

func (NoSystem) RequireRoot() error          { return nil }
func (NoSystem) InstalledPackages() []string { return nil }
func (NoSystem) ReloadServiceManager() error { return nil }
func (NoSystem) AlloyIsActive() bool         { return false }
func (NoSystem) StopAlloy() error            { return nil }
func (NoSystem) RestartAlloy() error         { return nil }
func (NoSystem) ReleaseInUse(string) bool    { return false }

type LinuxSystem struct{}

func (LinuxSystem) RequireRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root")
	}
	return nil
}

func (LinuxSystem) InstalledPackages() []string {
	var installed []string
	for _, name := range replacedPackages {
		if packageManagerReportsInstalled(name) {
			installed = append(installed, name)
		}
	}
	return installed
}

func packageManagerReportsInstalled(name string) bool {
	if commandExists("dpkg-query") {
		output, err := exec.Command("dpkg-query", "-W", "-f=${Status}", name).Output()
		if err == nil && strings.HasSuffix(string(output), " installed") {
			return true
		}
	}
	return commandExists("rpm") && exec.Command("rpm", "-q", name).Run() == nil
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func (LinuxSystem) ReloadServiceManager() error {
	if !commandExists("systemctl") {
		return nil
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}

func (LinuxSystem) AlloyIsActive() bool {
	return commandExists("systemctl") && exec.Command("systemctl", "is-active", "--quiet", "alloy.service").Run() == nil
}

func (LinuxSystem) StopAlloy() error {
	return exec.Command("systemctl", "stop", "alloy.service").Run()
}

func (LinuxSystem) RestartAlloy() error {
	return exec.Command("systemctl", "restart", "alloy.service").Run()
}

func (LinuxSystem) ReleaseInUse(directory string) bool {
	needle := []byte(directory + "/")
	processes, _ := filepath.Glob("/proc/[0-9]*")
	for _, process := range processes {
		for _, name := range []string{"maps", "environ", "cmdline"} {
			content, err := os.ReadFile(filepath.Join(process, name))
			if err == nil && bytes.Contains(content, needle) {
				return true
			}
		}
	}
	return false
}
