// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package langtools // import "go.opentelemetry.io/obi/pkg/internal/langtools"

import (
	"net"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Code hosting services name repositories as <domain>/<owner>/<repo>, so the owner,
// not the domain, identifies the organization.
var codeHostingDomains = []string{
	"github.com",
	"gitlab.com",
	"bitbucket.org",
	"codeberg.org",
	"gitea.com",
	"gitee.com",
}

func IsCodeHostingDomain(host string) bool {
	return slices.Contains(codeHostingDomains, host)
}

// DomainOrganization returns the organization label of the host's registrable domain,
// for example "opentelemetry" for "go.opentelemetry.io".
func DomainOrganization(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	organization, _, _ := strings.Cut(domain, ".")
	return organization
}
