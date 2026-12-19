// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// offsets.go defines the build identities, library type records, and database schema.
// It identifies compiler and crate versions from ELF metadata: compiler comments,
// source paths, and cargo-auditable dependency lists.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

type Layouts struct {
	ReaderBuffer, TLSCommon                               uint32
	TLSDeframerPointer, TLSDeframerUsed                   uint32
	TLSPlaintext, TLSDecrypter, TLSEncrypter, TLSSendable uint32
	RustlsEnabled, TLSExternalDeframer                    uint8
}

// Profile retains compiler-only support independently of the measured library types.
type Profile struct {
	Arch           string
	Rustc          string
	CompilerCommit string `json:",omitempty"`
}

// TypeOffsets is one measured library type; Measurement supplies its compiler and feature variant.
type TypeOffsets struct {
	Library string
	Version string
	Type    string
	Fields  map[string]uint32
}

type Measurement struct {
	Compiler Profile
	Variant  string
	Types    []TypeOffsets
}

// TypeLayout is stored once, regardless of how many builds share its offsets.
type TypeLayout struct {
	Type   string
	Fields map[string]uint32
}

// LibraryOffsets indexes a measured feature variant. Builds indexes Profiles;
// Types indexes the shared type layouts. Builds retains measurement provenance;
// runtime selection uses its architectures, independently of compiler versions.
type LibraryOffsets struct {
	Library  string
	Versions []string
	Variant  string
	Builds   []int
	Types    []int
}

type Database struct {
	Profiles  []Profile        `json:"profiles"`
	Types     []TypeLayout     `json:"types,omitempty"`
	Libraries []LibraryOffsets `json:"libraries,omitempty"`
}

// CrateVersions is the set of linked releases discovered in executable metadata.
type CrateVersions map[string][]string

// CrateMetadata keeps source failures separate from unrelated library versions.
// A library with any unsupported runtime source is excluded from Versions.
type CrateMetadata struct {
	Versions     map[string][]string
	SourceErrors map[string]error
}

type Build struct {
	Arch           string
	Rustc          string
	Crates         map[string][]string
	CompilerCommit string
}

// cargo-auditable's embedded dependency list, see
// https://github.com/rust-secure-code/cargo-auditable/blob/master/PARSING.md
const (
	rustAuditableSection = ".dep-v0"
	// the decompressed size limit PARSING.md recommends against zip bombs
	rustAuditableMaxBytes = 8 << 20
)

var (
	rustTrackedCrates = []string{"rustls", "hyper", "tokio"}
	// Cargo registry and vendor directories follow a separator, Bazel rules_rust
	// repositories are named <hub>__<crate>-<version>
	rustCrateVersion = regexp.MustCompile(
		`(?:^|[/\\ \x00]|__)(` + strings.Join(rustTrackedCrates, "|") + `)-([0-9]+\.[0-9]+\.[0-9]+[^/\\\x00\s]*)[/\\]`)
	rustCompilerVersion = regexp.MustCompile(`rustc version ([0-9]+\.[0-9]+\.[0-9]+) \(`)
	rustCompilerCommit  = regexp.MustCompile(`[/\\]rustc[/\\]([0-9a-f]{40})[/\\]`)
)

type rustAuditablePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// a string, or an {"Other": ...} object for unrecognized sources
	Source json.RawMessage `json:"source"`
	Kind   string          `json:"kind"`
}

// ReadCompiler identifies the architecture and rustc independently of Cargo metadata.
func ReadCompiler(f *elf.File) (Build, error) {
	var b Build
	switch f.Machine {
	case elf.EM_X86_64:
		b.Arch = "amd64"
	case elf.EM_AARCH64:
		b.Arch = "arm64"
	default:
		return b, errors.New("unsupported Rust ELF architecture")
	}

	var readErr error
	for _, section := range f.Sections {
		if !hasRustSourcePaths(section) {
			continue
		}
		data, err := section.Data()
		if err != nil {
			readErr = err
			continue
		}

		if version := rustCompilerVersion.FindSubmatch(data); len(version) > 0 {
			b.Rustc = string(version[1])
		}

		if commit := rustCompilerCommit.FindSubmatch(data); len(commit) > 0 {
			b.CompilerCommit = string(commit[1])
		}
	}

	if b.Rustc == "" && b.CompilerCommit == "" {
		return b, readErr
	}

	return b, nil
}

// ReadCrates identifies library versions using cargo-auditable metadata when present,
// falling back to source paths. Unsupported runtime sources invalidate only that
// library; malformed or unreadable metadata invalidates the entire result.
// Paths cannot establish a dependency's source or kind.
func ReadCrates(f *elf.File) (CrateMetadata, error) {
	crates := CrateMetadata{Versions: map[string][]string{}, SourceErrors: map[string]error{}}

	sections := f.Sections
	if metadata := f.Section(rustAuditableSection); metadata != nil {
		sections = []*elf.Section{metadata}
	}

	for _, section := range sections {
		if section.Name != rustAuditableSection && !hasRustSourcePaths(section) {
			continue
		}

		data, err := section.Data()
		if err != nil {
			return CrateMetadata{}, fmt.Errorf("reading %s: %w", section.Name, err)
		}

		if section.Name == rustAuditableSection {
			if err := addAuditableCrateVersions(crates, data); err != nil {
				return CrateMetadata{}, fmt.Errorf("reading %s: %w", section.Name, err)
			}
		} else {
			addPathCrateVersions(crates.Versions, data)
		}
	}

	return crates, nil
}

func hasRustSourcePaths(section *elf.Section) bool {
	return section.Name == ".comment" || strings.HasPrefix(section.Name, ".rodata")
}

func addCrateVersion(crates map[string][]string, name, version string) {
	if !slices.Contains(crates[name], version) {
		crates[name] = append(crates[name], version)
	}
}

func addPathCrateVersions(crates map[string][]string, data []byte) {
	for _, match := range rustCrateVersion.FindAllSubmatch(data, -1) {
		version := string(match[2])
		if !semver.IsValid("v" + version) {
			continue
		}
		addCrateVersion(crates, string(match[1]), version)
	}
}

// A git/local runtime copy may reuse a registry version with different layouts.
// Invalidate that library instead of selecting offsets from its registry copies.
func addAuditableCrateVersions(crates CrateMetadata, compressed []byte) error {
	reader, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return err
	}

	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, rustAuditableMaxBytes+1))
	if err != nil {
		return err
	}

	if len(data) > rustAuditableMaxBytes {
		return errors.New("dependency list exceeds the size limit")
	}

	var list struct {
		Packages []rustAuditablePackage `json:"packages"`
	}

	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}

	for _, pkg := range list.Packages {
		if !slices.Contains(rustTrackedCrates, pkg.Name) {
			continue
		}

		if pkg.Kind != "" && pkg.Kind != "runtime" {
			continue
		}

		var source string
		if json.Unmarshal(pkg.Source, &source) != nil || source != "crates.io" && source != "registry" {
			crates.SourceErrors[pkg.Name] = fmt.Errorf("%s %s has unsupported runtime source %s", pkg.Name, pkg.Version, pkg.Source)
			delete(crates.Versions, pkg.Name)
			continue
		}

		if crates.SourceErrors[pkg.Name] == nil {
			addCrateVersion(crates.Versions, pkg.Name, pkg.Version)
		}
	}

	return nil
}

var ErrUnsupportedCompiler = errors.New("unsupported Rust compiler")

// Earlier releases use a symbol mangling that the probe resolver does not support.
const minSupportedRustc = "v1.97.0"

// CheckCompiler checks whether the build uses a stable rustc release at or above the supported minimum.
// Newer releases need no database entry, the database is only consulted to identify a compiler from its commit.
func (d Database) CheckCompiler(build Build) error {
	build = d.InferBuild(build)
	if build.Rustc == "" {
		return fmt.Errorf("%w: could not identify rustc version on %s", ErrUnsupportedCompiler, build.Arch)
	}

	version := "v" + build.Rustc
	if !semver.IsValid(version) || semver.Prerelease(version) != "" || semver.Compare(version, minSupportedRustc) < 0 {
		return fmt.Errorf("%w %q on %s", ErrUnsupportedCompiler, build.Rustc, build.Arch)
	}

	return nil
}

// InferBuild fills in a compiler version the binary's comment section omits.
// Toolchain builds share one standard-library commit, so its source paths
// identify the compiler of any binary built with that toolchain.
func (d Database) InferBuild(build Build) Build {
	if build.Rustc != "" || build.CompilerCommit == "" {
		return build
	}

	for _, profile := range d.Profiles {
		if profile.Arch == build.Arch && profile.CompilerCommit == build.CompilerCommit {
			build.Rustc = profile.Rustc
			break
		}
	}

	return build
}
