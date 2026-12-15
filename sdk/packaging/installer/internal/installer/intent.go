package installer

import (
	"errors"
	"os"
	"regexp"
)

var extractionDirectory = regexp.MustCompile(`^\.extract-[0-9]+$`)

type releaseIntent struct {
	previous        Manifest
	manifestExisted bool
	prefixExisted   bool
	recorded        bool
}

func recordReleaseIntent(host Host, manifest Manifest, id string) (releaseIntent, error) {
	intent := releaseIntent{previous: manifest, manifestExisted: fileExists(host.ManifestPath()), prefixExisted: fileExists(host.PrefixDirectory())}
	if manifest.owns(id) {
		return intent, nil
	}
	intent.recorded = true
	return intent, saveManifest(host, manifest.withRelease(id))
}

func (i releaseIntent) forget(host Host) error {
	if !i.recorded {
		return nil
	}
	if i.manifestExisted {
		return saveManifest(host, i.previous)
	}
	err := removeIfPresent(host.ManifestPath())
	if !i.prefixExisted {
		os.Remove(host.PrefixDirectory())
	}
	return err
}

func removeInterruptedExtractions(host Host) error {
	if !fileExists(host.ManifestPath()) {
		return nil
	}
	entries, err := os.ReadDir(host.PrefixDirectory())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if entry.IsDir() && extractionDirectory.MatchString(entry.Name()) {
			failures = append(failures, os.RemoveAll(host.VersionDirectory(entry.Name())))
		}
	}
	return errors.Join(failures...)
}
