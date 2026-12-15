package installer

import (
	"encoding/json"
	"fmt"
	"slices"
)

type ReleaseRef struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}

type Manifest struct {
	Current            ReleaseRef        `json:"current"`
	Previous           ReleaseRef        `json:"previous"`
	Releases           []string          `json:"releases"`
	Provisioned        []string          `json:"provisioned"`
	EditableFileHashes map[string]string `json:"editableFileHashes"`
	SharedFileHashes   map[string]string `json:"sharedFileHashes"`
	NewDefaultHashes   map[string]string `json:"newDefaultHashes"`
}

func (m Manifest) isInstalled() bool {
	return m.Current.ID != ""
}

func (m Manifest) withCurrent(target ReleaseRef) Manifest {
	if m.isInstalled() && m.Current.ID != target.ID {
		m.Previous = m.Current
	}
	m.Current = target
	return m
}

func (m Manifest) isWanted(id string) bool {
	return id != "" && (id == m.Current.ID || id == m.Previous.ID)
}

func (m Manifest) owns(id string) bool {
	return isOneOf(id, m.Releases)
}

func (m Manifest) withRelease(id string) Manifest {
	if !m.owns(id) {
		m.Releases = append(append([]string(nil), m.Releases...), id)
	}
	return m
}

func (m Manifest) withoutReleases(ids []string) Manifest {
	var remaining []string
	for _, id := range m.Releases {
		if !isOneOf(id, ids) {
			remaining = append(remaining, id)
		}
	}
	m.Releases = remaining
	return m
}

func retainingOnly(releases []string) Manifest {
	return Manifest{EditableFileHashes: map[string]string{}, SharedFileHashes: map[string]string{}, NewDefaultHashes: map[string]string{}, Releases: releases}
}

func (m Manifest) isProvisioned(destination string) bool {
	return isOneOf(destination, m.Provisioned)
}

func (m Manifest) withProvisioned(destination string) Manifest {
	if !m.isProvisioned(destination) {
		m.Provisioned = append(append([]string(nil), m.Provisioned...), destination)
	}
	return m
}

func (m Manifest) withHashesCopied() Manifest {
	m.EditableFileHashes = copiedHashes(m.EditableFileHashes)
	m.SharedFileHashes = copiedHashes(m.SharedFileHashes)
	m.NewDefaultHashes = copiedHashes(m.NewDefaultHashes)
	return m
}

func copiedHashes(hashes map[string]string) map[string]string {
	copied := make(map[string]string, len(hashes))
	for path, hash := range hashes {
		copied[path] = hash
	}
	return copied
}

func loadManifest(host Host) (Manifest, error) {
	manifest := Manifest{EditableFileHashes: map[string]string{}, SharedFileHashes: map[string]string{}, NewDefaultHashes: map[string]string{}}
	content, err := readFileIfPresent(host.ManifestPath())
	if err != nil || content == nil {
		return manifest, err
	}
	if err = json.Unmarshal(content, &manifest); err != nil {
		return manifest, err
	}
	if err = manifest.requireSafeReleaseIDs(); err != nil {
		return Manifest{}, err
	}
	if manifest.EditableFileHashes == nil {
		manifest.EditableFileHashes = map[string]string{}
	}
	if manifest.SharedFileHashes == nil {
		manifest.SharedFileHashes = map[string]string{}
	}
	if manifest.NewDefaultHashes == nil {
		manifest.NewDefaultHashes = map[string]string{}
	}
	return manifest, nil
}

func (m Manifest) requireSafeReleaseIDs() error {
	if slices.Contains(m.Releases, "") {
		return fmt.Errorf("the manifest lists an empty release; it was not written by this installer")
	}
	ids := append([]string{m.Previous.ID, m.Current.ID}, m.Releases...)
	for _, id := range ids {
		if id != "" && !isSafeReleaseID(id) {
			return fmt.Errorf("the manifest names the release %q, which is not a valid release id; it was not written by this installer", id)
		}
	}
	return nil
}

func saveManifest(host Host, manifest Manifest) error {
	content, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomically(host.ManifestPath(), content, 0o644)
}

func releaseRef(release Release) ReleaseRef {
	return ReleaseRef{ID: release.ID, Revision: release.Revision}
}
