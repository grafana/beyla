package installer

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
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

func writeConfiguration(host Host, files []configurationFile, hashes map[string]string) error {
	for _, file := range files {
		if err := writeConfigurationFile(host, file, hashes); err != nil {
			return err
		}
	}
	return nil
}

func writeConfigurationFile(host Host, file configurationFile, hashes map[string]string) error {
	if !file.editable {
		return writeFileAtomically(host.Path(file.destination), file.content, 0o644)
	}
	return writeEditableFile(host.Path(file.destination), file, hashes)
}

func writeEditableFile(path string, file configurationFile, hashes map[string]string) error {
	existing, err := readFileIfPresent(path)
	if err != nil {
		return err
	}
	if existing == nil || unchangedSinceInstall(existing, hashes[file.destination]) || bytes.Equal(existing, file.content) {
		hashes[file.destination] = hashOf(file.content)
		return writeFileAtomically(path, file.content, 0o644)
	}
	return writeFileAtomically(path+newDefaultSuffix, file.content, 0o644)
}

func unchangedSinceInstall(content []byte, recordedHash string) bool {
	return recordedHash != "" && hashOf(content) == recordedHash
}

func hashOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func removeConfiguration(host Host, files []configurationFile, hashes map[string]string, includeEdited bool) error {
	for _, file := range files {
		path := host.Path(file.destination)
		if file.editable && !includeEdited && userHasEdited(path, hashes[file.destination]) {
			continue
		}
		if err := removeIfPresent(path); err != nil {
			return err
		}
		if err := removeIfPresent(path + newDefaultSuffix); err != nil {
			return err
		}
		removeEmptyParents(filepath.Dir(path), host.Path("/etc"))
	}
	return nil
}

func userHasEdited(path, recordedHash string) bool {
	content, err := readFileIfPresent(path)
	return err == nil && content != nil && !unchangedSinceInstall(content, recordedHash)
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
