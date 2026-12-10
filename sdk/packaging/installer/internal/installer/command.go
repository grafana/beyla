package installer

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	root := flags.String("root", "/", "directory to treat as the root of the host")
	prefix := flags.String("prefix", DefaultPrefix, "installation directory")
	purge := flags.Bool("purge", false, "uninstall: also remove edited configuration and data")
	force := flags.Bool("force", false, "install: allow a downgrade")
	sourceDirectory := flags.String("from", "", "personalize: directory with the configuration files")
	outputPath := flags.String("output", "", "personalize: file to create")
	flags.SetOutput(output)
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if !filepath.IsAbs(*prefix) || filepath.Clean(*prefix) == "/" {
		return fmt.Errorf("prefix must be an absolute directory other than /")
	}
	host := NewHost(*root, *prefix)
	switch command {
	case "personalize":
		return personalize(*sourceDirectory, *outputPath)
	case "payload":
		return printPayload(output)
	case "install":
		return Install(host, release, archive, *force)
	case "rollback":
		return Rollback(host)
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

func uninstall(output io.Writer, host Host, purge bool) error {
	retained, err := Uninstall(host, purge)
	if len(retained) > 0 {
		fmt.Fprintf(output, "left in place because running processes still use them: %v\n", retained)
	}
	return err
}

func usageError() error {
	return fmt.Errorf("usage: installer install|rollback|uninstall|files|version|status|payload|personalize [--prefix DIR] [--root DIR] [--purge] [--force] [--from DIR --output FILE]")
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
	executable, err := os.Open(selfExecutable)
	if err != nil {
		return err
	}
	defer executable.Close()
	size, err := fileSize(executable)
	if err != nil {
		return err
	}
	payload, originalLength, err := readPayload(executable, size)
	if err != nil {
		return err
	}
	if payload == nil {
		_, err = fmt.Fprintf(output, "no payload\noriginal executable length: %d\n", originalLength)
		return err
	}
	compressedSize := size - originalLength - payloadFooterSize
	_, err = fmt.Fprintf(output, "payload version %d, %d bytes compressed: %s\noriginal executable length: %d\n", payloadVersion, compressedSize, strings.Join(payload.names(), " "), originalLength)
	return err
}
