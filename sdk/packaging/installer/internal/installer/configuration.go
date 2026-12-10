package installer

import (
	"bytes"
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

//go:embed templates
var templates embed.FS

const (
	prefixPlaceholder              = "@PREFIX@"
	configurationRoot              = "etc"
	editableConfigurationDirectory = "etc/grafana-opentelemetry/"
)

type configurationFile struct {
	destination string
	content     []byte
	editable    bool
}

func configurationFromTree(tree fs.FS, prefix string) ([]configurationFile, error) {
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
			content:     bytes.ReplaceAll(content, []byte(prefixPlaceholder), []byte(prefix)),
			editable:    strings.HasPrefix(path, editableConfigurationDirectory),
		})
		return nil
	})
	return files, err
}

func releaseConfiguration(host Host, id string) ([]configurationFile, error) {
	fromPayload, err := configurationFromTree(os.DirFS(host.VersionDirectory(id)), host.Prefix)
	if err != nil {
		return nil, err
	}
	templateTree, err := fs.Sub(templates, "templates")
	if err != nil {
		return nil, err
	}
	fromTemplates, err := configurationFromTree(templateTree, host.Prefix)
	if err != nil {
		return nil, err
	}
	return append(fromPayload, fromTemplates...), nil
}

func writeConfiguration(host Host, files []configurationFile) error {
	for _, file := range files {
		if err := writeConfigurationFile(host, file); err != nil {
			return err
		}
	}
	return nil
}

func writeConfigurationFile(host Host, file configurationFile) error {
	path := host.Path(file.destination)
	if file.editable && fileExists(path) {
		return nil
	}
	return writeFileAtomically(path, file.content, 0o644)
}

func removeConfiguration(host Host, files []configurationFile, includeEditable bool) error {
	for _, file := range files {
		if file.editable && !includeEditable {
			continue
		}
		if err := os.Remove(host.Path(file.destination)); err != nil && !os.IsNotExist(err) {
			return err
		}
		removeEmptyParents(filepath.Dir(host.Path(file.destination)), host.Path("/etc"))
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
