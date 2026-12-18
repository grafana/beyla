// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"debug/buildinfo"
	"strings"

	"golang.org/x/mod/module"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/internal/langtools"
)

// ResolveServiceMetadata infers a missing service namespace from the main module.
func ResolveServiceMetadata(fi *exec.FileInfo) error {
	if fi.ServiceAttrs().UID.Namespace != "" {
		return nil
	}
	f, err := fi.OpenExecutable()
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := buildinfo.Read(f)
	if err != nil {
		return err
	}
	fi.SetAutoServiceNamespace(goModuleNamespace(info.Main.Path))
	return nil
}

func goModuleNamespace(path string) string {
	if module.CheckPath(path) != nil {
		return ""
	}
	host, rest, _ := strings.Cut(path, "/")
	switch {
	case host == "git.sr.ht":
		var ok bool
		rest, ok = strings.CutPrefix(rest, "~")
		if !ok {
			return ""
		}
		fallthrough
	case langtools.IsCodeHostingDomain(host):
		owner, _, hasRepo := strings.Cut(rest, "/")
		if hasRepo {
			return owner
		}
		return ""
	case host == "gopkg.in":
		return ""
	}
	return langtools.DomainOrganization(host)
}
