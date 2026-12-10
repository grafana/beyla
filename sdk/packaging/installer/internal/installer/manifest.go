package installer

import (
	"encoding/json"
	"os"
)

type Manifest struct {
	CurrentID string `json:"currentId"`
}

func loadManifest(host Host) (Manifest, error) {
	content, err := readFileIfPresent(host.ManifestPath())
	if err != nil || content == nil {
		return Manifest{}, err
	}
	var manifest Manifest
	return manifest, json.Unmarshal(content, &manifest)
}

func saveManifest(host Host, manifest Manifest) error {
	content, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomically(host.ManifestPath(), content, 0o644)
}

func removeManifest(host Host) error {
	return os.Remove(host.ManifestPath())
}
