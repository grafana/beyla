package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	unprivilegedID      = 65534
	validationTimeout   = 30 * time.Second
	maxValidationOutput = 2048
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
	StartAlloy() error
	AlloyIsEnabled() bool
	LoadedAlloyUnit() string
	EnableAlloy() error
	DisableAlloy() error
	ValidateAlloyConfig(binary, config string, hideOutput bool) error
	ReleaseInUse(directory string) bool
	RequireTrustedLocation(path string) error
}

type NoSystem struct{}

func (NoSystem) RequireRoot() error          { return nil }
func (NoSystem) InstalledPackages() []string { return nil }
func (NoSystem) ReloadServiceManager() error { return nil }
func (NoSystem) AlloyIsActive() bool         { return false }
func (NoSystem) StopAlloy() error            { return nil }
func (NoSystem) RestartAlloy() error         { return nil }
func (NoSystem) StartAlloy() error           { return nil }
func (NoSystem) AlloyIsEnabled() bool        { return false }
func (NoSystem) LoadedAlloyUnit() string     { return "" }
func (NoSystem) EnableAlloy() error          { return nil }
func (NoSystem) DisableAlloy() error         { return nil }
func (NoSystem) ValidateAlloyConfig(string, string, bool) error {
	return nil
}
func (NoSystem) ReleaseInUse(string) bool { return false }

func (NoSystem) RequireTrustedLocation(string) error { return nil }

type LinuxSystem struct{}

func (LinuxSystem) RequireRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root")
	}
	return nil
}

func (LinuxSystem) RequireTrustedLocation(path string) error {
	return trustedPath{root: "/", owner: 0}.require(path)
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
	if !commandExists("systemctl") {
		return nil
	}
	return exec.Command("systemctl", "stop", "alloy.service").Run()
}

func (LinuxSystem) RestartAlloy() error {
	return exec.Command("systemctl", "restart", "alloy.service").Run()
}

func (LinuxSystem) StartAlloy() error {
	return exec.Command("systemctl", "start", "alloy.service").Run()
}

func (LinuxSystem) AlloyIsEnabled() bool {
	return commandExists("systemctl") && exec.Command("systemctl", "is-enabled", "--quiet", "alloy.service").Run() == nil
}

func (LinuxSystem) LoadedAlloyUnit() string {
	if !commandExists("systemctl") {
		return ""
	}
	output, err := exec.Command("systemctl", "show", "alloy.service", "-p", "LoadState", "-p", "FragmentPath").Output()
	if err != nil {
		return ""
	}
	return loadedFragmentPath(string(output))
}

func loadedFragmentPath(output string) string {
	properties := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if name, value, found := strings.Cut(line, "="); found {
			properties[name] = value
		}
	}
	if properties["LoadState"] != "loaded" {
		return ""
	}
	return properties["FragmentPath"]
}

func (LinuxSystem) EnableAlloy() error {
	return exec.Command("systemctl", "enable", "alloy.service").Run()
}

func (LinuxSystem) DisableAlloy() error {
	if !commandExists("systemctl") {
		return nil
	}
	return exec.Command("systemctl", "disable", "alloy.service").Run()
}

func (LinuxSystem) ValidateAlloyConfig(binary, config string, hideOutput bool) error {
	deadline, cancel := context.WithTimeout(context.Background(), validationTimeout)
	defer cancel()
	command := validationCommand(deadline, binary, config)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: unprivilegedID, Gid: unprivilegedID, Groups: []uint32{}}}
	output, err := command.CombinedOutput()
	if err == nil {
		return nil
	}
	return validationFailure(err, output, hideOutput)
}

func validationCommand(ctx context.Context, binary, config string) *exec.Cmd {
	command := exec.CommandContext(ctx, binary, "validate", config)
	command.Dir = "/"
	command.Env = validationEnvironment()
	return command
}

func validationFailure(err error, output []byte, hideOutput bool) error {
	var exit *exec.ExitError
	reason := err.Error()
	if errors.As(err, &exit) {
		reason = fmt.Sprintf("exit status %d", exit.ExitCode())
	}
	if hideOutput {
		return fmt.Errorf("alloy validate rejected the configuration (%s); the output is not shown because credentials are configured, run it as the service user to see it", reason)
	}
	if len(output) > maxValidationOutput {
		output = output[:maxValidationOutput]
	}
	return fmt.Errorf("alloy validate rejected the configuration (%s): %s", reason, strings.TrimSpace(string(output)))
}

func (LinuxSystem) ReleaseInUse(directory string) bool {
	needles := releaseNeedles(directory)
	processes, _ := filepath.Glob("/proc/[0-9]*")
	for _, process := range processes {
		for _, name := range []string{"maps", "environ", "cmdline"} {
			content, err := os.ReadFile(filepath.Join(process, name))
			if err == nil && containsAny(content, needles) {
				return true
			}
		}
	}
	return false
}

func releaseNeedles(directory string) [][]byte {
	needles := [][]byte{[]byte(directory + "/")}
	if resolved, err := filepath.EvalSymlinks(directory); err == nil && resolved != directory {
		needles = append(needles, []byte(resolved+"/"))
	}
	return needles
}

func containsAny(content []byte, needles [][]byte) bool {
	for _, needle := range needles {
		if bytes.Contains(content, needle) {
			return true
		}
	}
	return false
}

func validationEnvironment() []string {
	hostname, _ := os.Hostname()
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent", "HOSTNAME=" + hostname}
}
