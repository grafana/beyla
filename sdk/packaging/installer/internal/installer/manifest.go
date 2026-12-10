package installer

import "encoding/json"

type ReleaseRef struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}

type Manifest struct {
	Current            ReleaseRef        `json:"current"`
	Previous           ReleaseRef        `json:"previous"`
	Releases           []string          `json:"releases"`
	Provisioned        []string          `json:"provisioned"`
	EnabledByInstaller bool              `json:"enabledByInstaller"`
	EditableFileHashes map[string]string `json:"editableFileHashes"`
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
	return Manifest{EditableFileHashes: map[string]string{}, Releases: releases}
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
	copied := make(map[string]string, len(m.EditableFileHashes))
	for path, hash := range m.EditableFileHashes {
		copied[path] = hash
	}
	m.EditableFileHashes = copied
	return m
}

func loadManifest(host Host) (Manifest, error) {
	manifest := Manifest{EditableFileHashes: map[string]string{}}
	content, err := readFileIfPresent(host.ManifestPath())
	if err != nil || content == nil {
		return manifest, err
	}
	err = json.Unmarshal(content, &manifest)
	if manifest.EditableFileHashes == nil {
		manifest.EditableFileHashes = map[string]string{}
	}
	return manifest, err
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
