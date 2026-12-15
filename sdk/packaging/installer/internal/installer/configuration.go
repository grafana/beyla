package installer

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed templates
var templates embed.FS

const (
	prefixPlaceholder              = "@PREFIX@"
	releasePlaceholder             = "@RELEASE@"
	configurationRoot              = "etc"
	editableConfigurationDirectory = "etc/grafana-opentelemetry/"
	newDefaultSuffix               = ".new"
)

type configurationFile struct {
	destination string
	content     []byte
	editable    bool
	provisioned bool
	mode        os.FileMode
}

func (f configurationFile) permissions() os.FileMode {
	if f.mode == 0 {
		return 0o644
	}
	return f.mode
}

func configurationFromTree(tree fs.FS, prefix, releaseDirectory string) ([]configurationFile, error) {
	renderer := strings.NewReplacer(prefixPlaceholder, prefix, releasePlaceholder, releaseDirectory)
	var files []configurationFile
	err := fs.WalkDir(tree, configurationRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := fs.ReadFile(tree, path)
		if err != nil {
			return err
		}
		files = append(files, configurationFile{
			destination: "/" + path,
			content:     []byte(renderer.Replace(string(content))),
			editable:    strings.HasPrefix(path, editableConfigurationDirectory),
		})
		return nil
	})
	return files, err
}

func releaseConfiguration(host Host, id string) ([]configurationFile, error) {
	fromPayload, err := configurationFromTree(os.DirFS(host.VersionDirectory(id)), host.Prefix, host.ReleasePath(id))
	if err != nil {
		return nil, err
	}
	templateTree, err := fs.Sub(templates, "templates")
	if err != nil {
		return nil, err
	}
	fromTemplates, err := configurationFromTree(templateTree, host.Prefix, host.ReleasePath(id))
	if err != nil {
		return nil, err
	}
	return append(fromPayload, fromTemplates...), nil
}

func alloyEnvironmentDestination() string {
	return "/" + editableConfigurationDirectory + alloyEnvironmentName
}

func payloadDestination(name string) string {
	return "/" + editableConfigurationDirectory + name
}

func payloadFileMode(name string) os.FileMode {
	if name == alloyEnvironmentName {
		return 0o600
	}
	return 0o644
}

func configurationFromManifest(manifest Manifest) []configurationFile {
	var files []configurationFile
	for _, destination := range slices.Sorted(maps.Keys(manifest.SharedFileHashes)) {
		files = append(files, configurationFile{destination: destination})
	}
	editable := slices.Sorted(maps.Keys(manifest.EditableFileHashes))
	editable = append(editable, slices.Sorted(maps.Keys(manifest.NewDefaultHashes))...)
	for _, destination := range editable {
		if !hasDestination(files, destination) {
			files = append(files, configurationFile{destination: destination, editable: true})
		}
	}
	return withProvisionedPaths(files, manifest)
}

func withPayloadFiles(files []configurationFile, payload *Payload) []configurationFile {
	if payload == nil {
		return files
	}
	merged := append([]configurationFile(nil), files...)
	for _, name := range payload.names() {
		merged = replacingDestination(merged, configurationFile{
			destination: payloadDestination(name),
			content:     payload.Files[name],
			editable:    true,
			provisioned: true,
			mode:        payloadFileMode(name),
		})
	}
	return merged
}

func replacingDestination(files []configurationFile, replacement configurationFile) []configurationFile {
	for index, file := range files {
		if file.destination == replacement.destination {
			files[index] = replacement
			return files
		}
	}
	return append(files, replacement)
}

func withProvisionedPaths(files []configurationFile, manifest Manifest) []configurationFile {
	merged := append([]configurationFile(nil), files...)
	for _, destination := range manifest.Provisioned {
		if !hasDestination(merged, destination) {
			name := filepath.Base(destination)
			merged = append(merged, configurationFile{destination: destination, editable: true, mode: payloadFileMode(name)})
		}
	}
	return merged
}

func withContractFiles(files []configurationFile) []configurationFile {
	merged := append([]configurationFile(nil), files...)
	for _, name := range payloadFileNames {
		if destination := payloadDestination(name); !hasDestination(merged, destination) {
			merged = append(merged, configurationFile{destination: destination, editable: true, mode: payloadFileMode(name)})
		}
	}
	return merged
}

func hasDestination(files []configurationFile, destination string) bool {
	for _, file := range files {
		if file.destination == destination {
			return true
		}
	}
	return false
}

func writeConfiguration(host Host, files []configurationFile, manifest *Manifest, warnings io.Writer) error {
	for _, file := range files {
		if err := writeConfigurationFile(host, file, manifest, warnings); err != nil {
			return err
		}
	}
	return nil
}

func writeConfigurationFile(host Host, file configurationFile, manifest *Manifest, warnings io.Writer) error {
	if !file.editable {
		manifest.SharedFileHashes[file.destination] = hashOf(file.content)
		return writeFileAtomically(host.Path(file.destination), file.content, 0o644)
	}
	return writeEditableFile(host.Path(file.destination), file, manifest, warnings)
}

func writeEditableFile(path string, file configurationFile, manifest *Manifest, warnings io.Writer) error {
	existing, err := readFileIfPresent(path)
	if err != nil {
		return err
	}
	if file.provisioned {
		return writeProvisionedFile(path, file, manifest, existing)
	}
	if isSymlink(path) {
		return writeNewDefault(path+newDefaultSuffix, file, manifest, warnings)
	}
	if existing == nil || bytes.Equal(existing, file.content) || (installerWrote(existing, *manifest, file.destination) && !manifest.isProvisioned(file.destination)) {
		manifest.EditableFileHashes[file.destination] = hashOf(file.content)
		return writeFileAtomically(path, file.content, file.permissions())
	}
	return writeNewDefault(path+newDefaultSuffix, file, manifest, warnings)
}

func writeNewDefault(path string, file configurationFile, manifest *Manifest, warnings io.Writer) error {
	existing, err := readFileIfPresent(path)
	if err != nil {
		return err
	}
	if isSymlink(path) || existing != nil && !bytes.Equal(existing, file.content) && !unchangedSinceInstall(existing, manifest.NewDefaultHashes[file.destination]) {
		if warnings != nil {
			fmt.Fprintf(warnings, "warning: %s was not written by this installer and is kept, so the new default of %s was not written\n", file.destination+newDefaultSuffix, file.destination)
		}
		return nil
	}
	manifest.NewDefaultHashes[file.destination] = hashOf(file.content)
	return writeFileAtomically(path, file.content, 0o644)
}

func writeProvisionedFile(path string, file configurationFile, manifest *Manifest, existing []byte) error {
	if existing != nil && !installerWrote(existing, *manifest, file.destination) {
		return fmt.Errorf("%s was changed outside the installer", file.destination)
	}
	manifest.EditableFileHashes[file.destination] = hashOf(file.content)
	*manifest = manifest.withProvisioned(file.destination)
	return writeFileAtomically(path, file.content, file.permissions())
}

func installerWrote(content []byte, manifest Manifest, destination string) bool {
	return unchangedSinceInstall(content, manifest.EditableFileHashes[destination])
}

func unchangedSinceInstall(content []byte, recordedHash string) bool {
	return recordedHash != "" && hashOf(content) == recordedHash
}

func hashOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func removeConfiguration(host Host, files []configurationFile, manifest Manifest, includeEdited bool) ([]string, error) {
	var kept []string
	for _, file := range files {
		path := host.Path(file.destination)
		foreignNewDefault, err := removeNewDefault(path+newDefaultSuffix, manifest.NewDefaultHashes[file.destination])
		if err != nil {
			return kept, err
		}
		if foreignNewDefault {
			kept = append(kept, file.destination+newDefaultSuffix)
		}
		if file.editable && !includeEdited && (manifest.isProvisioned(file.destination) || userHasEdited(path, manifest.EditableFileHashes[file.destination])) {
			continue
		}
		if !file.editable && userHasEdited(path, manifest.SharedFileHashes[file.destination]) {
			kept = append(kept, file.destination)
			continue
		}
		if err := removeIfPresent(path); err != nil {
			return kept, err
		}
		removeEmptyParents(filepath.Dir(path), host.Path("/etc"))
	}
	return kept, nil
}

func removeNewDefault(path, recordedHash string) (bool, error) {
	if userHasEdited(path, recordedHash) {
		return true, nil
	}
	return false, removeIfPresent(path)
}

func userHasEdited(path, recordedHash string) bool {
	if isSymlink(path) {
		return true
	}
	content, err := readFileIfPresent(path)
	return err == nil && content != nil && !unchangedSinceInstall(content, recordedHash)
}

func isSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func removeEmptyParents(directory, stopAt string) {
	for directory != stopAt && strings.HasPrefix(directory, stopAt) {
		if os.Remove(directory) != nil {
			return
		}
		directory = filepath.Dir(directory)
	}
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
