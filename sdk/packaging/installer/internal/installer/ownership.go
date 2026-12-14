package installer

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"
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

func otherInstallationEntries(preload, own string) []string {
	var others []string
	for _, entry := range strings.FieldsFunc(preload, func(r rune) bool { return unicode.IsSpace(r) || r == ':' }) {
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
		if existing != nil && !bytes.Equal(existing, file.content) && !unchangedSinceInstall(existing, manifest.SharedFileHashes[file.destination]) {
			foreign = append(foreign, file.destination)
		}
	}
	if len(foreign) > 0 {
		return fmt.Errorf("not written by this installer, or changed since: %s; remove them, or uninstall the installation they belong to", strings.Join(foreign, ", "))
	}
	return nil
}
