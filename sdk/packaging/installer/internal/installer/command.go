package installer

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
)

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
	flags.SetOutput(output)
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if !filepath.IsAbs(*prefix) || filepath.Clean(*prefix) == "/" {
		return fmt.Errorf("prefix must be an absolute directory other than /")
	}
	host := NewHost(*root, *prefix)
	switch command {
	case "install":
		return Install(host, release, archive)
	case "uninstall":
		return Uninstall(host, *purge)
	case "version":
		return printVersion(output, release)
	case "status":
		return printStatus(output, host, release)
	}
	return usageError()
}

func usageError() error {
	return fmt.Errorf("usage: installer install|uninstall|version|status [--prefix DIR] [--root DIR] [--purge]")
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
	if manifest.CurrentID == "" {
		_, err = fmt.Fprintf(output, "not installed; this installer carries %s\n", release.ID)
		return err
	}
	_, err = fmt.Fprintf(output, "installed %s; this installer carries %s\n", manifest.CurrentID, release.ID)
	return err
}
