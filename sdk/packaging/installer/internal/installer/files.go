package installer

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

func InstalledFiles(host Host) ([]string, error) {
	manifest, err := loadManifest(host)
	if err != nil {
		return nil, err
	}
	if !manifest.isInstalled() {
		return nil, fmt.Errorf("not installed under %s", host.Prefix)
	}
	files := []string{host.ManifestPath(), host.CurrentLink()}
	for _, id := range installedReleaseIDs(host, manifest) {
		releaseFiles, err := releaseDirectoryFiles(host, id)
		if err != nil {
			return nil, err
		}
		files = append(files, releaseFiles...)
	}
	configurationPaths, err := configurationFilePaths(host, manifest)
	if err != nil {
		return nil, err
	}
	return sortedWithoutRoot(host, append(files, configurationPaths...)), nil
}

func installedReleaseIDs(host Host, manifest Manifest) []string {
	var ids []string
	for _, id := range manifest.Releases {
		if fileExists(host.VersionDirectory(id)) {
			ids = append(ids, id)
		}
	}
	return ids
}

func releaseDirectoryFiles(host Host, id string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(host.VersionDirectory(id), func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			files = append(files, path)
		}
		return err
	})
	return files, err
}

func configurationFilePaths(host Host, manifest Manifest) ([]string, error) {
	configuration, err := releaseConfiguration(host, manifest.Current.ID)
	if err != nil {
		return nil, err
	}
	configuration = withProvisionedPaths(configuration, manifest)
	var paths []string
	for _, file := range configuration {
		path := host.Path(file.destination)
		paths = append(paths, path)
		if fileExists(path + newDefaultSuffix) {
			paths = append(paths, path+newDefaultSuffix)
		}
	}
	return paths, nil
}

func sortedWithoutRoot(host Host, paths []string) []string {
	relative := make([]string, len(paths))
	for index, path := range paths {
		relative[index] = "/" + strings.TrimPrefix(strings.TrimPrefix(path, host.Root), "/")
	}
	sort.Strings(relative)
	return relative
}
