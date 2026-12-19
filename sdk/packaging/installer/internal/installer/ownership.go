package installer

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

const injectorLibrarySuffix = "/current/injector/libotelinject.so"

func verifySingleInstallation(host Host) error {
	content, err := readFileIfPresent(host.PreloadFile())
	if err != nil {
		return err
	}
	if others := otherInstallationEntries(string(content), host.InjectorLibraryPath()); len(others) > 0 {
		return fmt.Errorf("%s lists another installation: %s; only one installation per host is supported, uninstall it first", host.PreloadFile(), strings.Join(others, ", "))
	}
	return nil
}

func verifyNoForeignUnit(host Host) error {
	if _, err := os.Lstat(host.Path(alloyUnitDestination)); err == nil {
		return nil
	}
	if fragment := host.System.LoadedAlloyUnit(); fragment != "" {
		return fmt.Errorf("systemd already loads alloy.service from %s, which this installer did not write; remove that service first", fragment)
	}
	return nil
}

func otherInstallationEntries(preload, own string) []string {
	var others []string
	for _, entry := range preloadEntries(preload) {
		if entry != own && strings.HasSuffix(entry, injectorLibrarySuffix) {
			others = append(others, entry)
		}
	}
	return others
}

func verifySharedFiles(host Host, manifest Manifest, files []configurationFile) error {
	var foreign []string
	for _, file := range files {
		if file.editable {
			continue
		}
		existing, err := readFileIfPresent(host.Path(file.destination))
		if err != nil {
			return err
		}
		if isSymlink(host.Path(file.destination)) || existing != nil && !bytes.Equal(existing, file.content) && !unchangedSinceInstall(existing, manifest.SharedFileHashes[file.destination]) {
			foreign = append(foreign, file.destination)
		}
	}
	if len(foreign) > 0 {
		return fmt.Errorf("not written by this installer, or changed since: %s; remove them, or uninstall the installation they belong to", strings.Join(foreign, ", "))
	}
	return nil
}
