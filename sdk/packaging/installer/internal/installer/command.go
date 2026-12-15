package installer

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var selfExecutable = "/proc/self/exe"

func Run(arguments []string, archive, releaseJSON []byte, output io.Writer) error {
	release, err := ParseRelease(releaseJSON)
	if err != nil {
		return err
	}
	if len(arguments) == 0 {
		return usageError()
	}
	command, flags := arguments[0], flag.NewFlagSet(arguments[0], flag.ContinueOnError)
	prefix := flags.String("prefix", DefaultPrefix, "installation directory")
	purge := flags.Bool("purge", false, "uninstall: also remove edited configuration and data")
	force := flags.Bool("force", false, "install: allow a downgrade")
	start := flags.Bool("start", false, "install: enable and start alloy")
	sourceDirectory := flags.String("from", "", "personalize: directory with the configuration files")
	outputPath := flags.String("output", "", "personalize: file to create")
	flags.SetOutput(output)
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; options go after the command", flags.Arg(0))
	}
	if err := validatePrefix(*prefix); err != nil {
		return err
	}
	host := NewHost(*prefix)
	if err := verifyPrefixLocation(host); err != nil {
		return err
	}
	switch command {
	case "personalize":
		return personalize(*sourceDirectory, *outputPath)
	case "payload":
		return printPayload(output)
	case "install":
		return install(output, host, release, archive, InstallOptions{Force: *force, Start: *start})
	case "rollback":
		return Rollback(host, output)
	case "uninstall":
		return uninstall(output, host, *purge)
	case "version":
		return printVersion(output, release)
	case "status":
		return printStatus(output, host, release)
	case "files":
		return printFiles(output, host)
	}
	return usageError()
}

func validatePrefix(prefix string) error {
	if !filepath.IsAbs(prefix) || filepath.Clean(prefix) == "/" {
		return fmt.Errorf("prefix must be an absolute directory other than /")
	}
	if filepath.Clean(prefix) != prefix {
		return fmt.Errorf("prefix %q must be written in its shortest form, %q", prefix, filepath.Clean(prefix))
	}
	if managed := overlappingManagedDirectory(prefix, managedPaths); managed != "" {
		return fmt.Errorf("prefix %q overlaps %s, which the installer manages; choose another directory", prefix, managed)
	}
	for _, character := range prefix {
		if !isPrefixCharacter(character) {
			return fmt.Errorf("prefix %q contains %q; use only letters, digits and / . _ + -", prefix, character)
		}
	}
	return nil
}

var managedPaths = []string{
	"/etc/grafana-opentelemetry",
	"/etc/systemd/system",
	"/etc/ld.so.preload",
	"/var/lib/alloy",
	"/var/lib/private/alloy",
}

func overlappingManagedDirectory(prefix string, managedPaths []string) string {
	for _, managed := range managedPaths {
		if isWithin(prefix, managed) || isWithin(managed, prefix) {
			return managed
		}
	}
	return ""
}

func isWithin(path, directory string) bool {
	return path == directory || strings.HasPrefix(path, directory+"/")
}

func isPrefixCharacter(character rune) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' ||
		strings.ContainsRune("/._+-", character)
}

func uninstall(output io.Writer, host Host, purge bool) error {
	report, err := Uninstall(host, purge)
	if len(report.RetainedReleases) > 0 {
		fmt.Fprintf(output, "left in place because running processes or the Alloy service still use them: %v\n", report.RetainedReleases)
	}
	if len(report.KeptForeignFiles) > 0 {
		fmt.Fprintf(output, "left in place because this installer did not write them, or they changed since: %v\n", report.KeptForeignFiles)
	}
	if report.PurgeSkipped != "" {
		fmt.Fprintf(output, "not everything was purged, as it may belong to another installation: %s\n", report.PurgeSkipped)
	}
	if report.ServiceLeftAlone {
		fmt.Fprintln(output, "alloy.service was not stopped or disabled: its unit is not the one this installer wrote")
	}
	if len(report.KeptCredentialFiles) > 0 {
		fmt.Fprintf(output, "kept, and holding credentials; remove with --purge: %v\n", report.KeptCredentialFiles)
	}
	return err
}

func usageError() error {
	return fmt.Errorf("usage: installer install|rollback|uninstall|files|version|status|payload|personalize [--prefix DIR] [--purge] [--force] [--start] [--from DIR --output FILE]")
}

func printVersion(output io.Writer, release Release) error {
	_, err := fmt.Fprintf(output, "revision %s (%s, %s)\ncomponents: %v\n", release.Revision, release.ID, release.Architecture, release.Components)
	return err
}

func printStatus(output io.Writer, host Host, release Release) error {
	manifest, err := loadManifest(host)
	if err != nil {
		return err
	}
	if !manifest.isInstalled() {
		_, err = fmt.Fprintf(output, "not installed; this installer carries %s\n", release.ID)
		return err
	}
	_, err = fmt.Fprintf(output, "installed %s; this installer carries %s\n", manifest.Current.ID, release.ID)
	return err
}

func printFiles(output io.Writer, host Host) error {
	files, err := InstalledFiles(host)
	if err != nil {
		return err
	}
	for _, file := range files {
		if _, err := fmt.Fprintln(output, file); err != nil {
			return err
		}
	}
	return nil
}

type inspectedExecutable struct {
	payload        *Payload
	originalLength int64
	info           os.FileInfo
}

func inspectSelf() (inspectedExecutable, error) {
	executable, err := os.Open(selfExecutable)
	if err != nil {
		return inspectedExecutable{}, err
	}
	defer executable.Close()
	info, err := executable.Stat()
	if err != nil {
		return inspectedExecutable{}, err
	}
	payload, originalLength, err := readPayload(executable, info.Size())
	return inspectedExecutable{payload: payload, originalLength: originalLength, info: info}, err
}

func install(output io.Writer, host Host, release Release, archive []byte, options InstallOptions) error {
	self, err := inspectSelf()
	if err != nil {
		return err
	}
	options.Payload = self.payload
	options.Warnings = output
	if self.payload != nil {
		WarnAboutPersonalizedExecutable(self.info, self.payload, output)
	}
	return Install(host, release, archive, options)
}

func personalize(sourceDirectory, outputPath string) error {
	if sourceDirectory == "" || outputPath == "" {
		return fmt.Errorf("personalize needs --from and --output")
	}
	executable, err := os.Open(selfExecutable)
	if err != nil {
		return err
	}
	defer executable.Close()
	return Personalize(executable, sourceDirectory, outputPath)
}

func printPayload(output io.Writer) error {
	self, err := inspectSelf()
	if err != nil {
		return err
	}
	if self.payload == nil {
		_, err = fmt.Fprintf(output, "no payload\noriginal executable length: %d\n", self.originalLength)
		return err
	}
	compressedSize := self.info.Size() - self.originalLength - payloadFooterSize
	_, err = fmt.Fprintf(output, "payload version %d, %d bytes compressed: %s\noriginal executable length: %d\n", payloadVersion, compressedSize, strings.Join(self.payload.names(), " "), self.originalLength)
	return err
}

func verifyPrefixLocation(host Host) error {
	if err := requirePlainPrefix(host); err != nil {
		return err
	}
	if managed := overlappingManagedDirectory(host.Prefix, resolvedManagedPaths(host)); managed != "" {
		return fmt.Errorf("prefix %q overlaps %s, which the installer manages; choose another directory", host.Prefix, managed)
	}
	return nil
}

func requirePlainPrefix(host Host) error {
	current, shown := host.Root, ""
	for _, element := range strings.Split(strings.Trim(host.Prefix, "/"), "/") {
		current, shown = filepath.Join(current, element), shown+"/"+element
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link; the prefix must not contain symbolic links", shown)
		}
	}
	return nil
}

func resolvedManagedPaths(host Host) []string {
	root, err := filepath.EvalSymlinks(host.Root)
	if err != nil {
		return managedPaths
	}
	resolved := slices.Clone(managedPaths)
	for _, managed := range managedPaths {
		target, err := filepath.EvalSymlinks(host.Path(managed))
		if relative, relErr := filepath.Rel(root, target); err == nil && relErr == nil {
			resolved = append(resolved, "/"+relative)
		}
	}
	return resolved
}
