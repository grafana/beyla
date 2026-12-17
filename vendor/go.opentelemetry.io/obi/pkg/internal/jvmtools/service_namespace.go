// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package jvmtools // import "go.opentelemetry.io/obi/pkg/internal/jvmtools"

import (
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"go.opentelemetry.io/obi/pkg/internal/langtools"
)

const (
	mavenMetadataPrefix = "META-INF/maven/"
	mavenPOMProperties  = "/pom.properties"
)

// Packages of launchers and application servers whose main class does not belong
// to the application being run.
var launcherPackages = []string{
	"com.ibm.ws",
	"com.intellij.rt",
	"com.sun.enterprise",
	"io.quarkus.bootstrap",
	"io.quarkus.runner",
	"org.apache.catalina",
	"org.apache.maven",
	"org.codehaus.plexus.classworlds",
	"org.eclipse.jetty",
	"org.glassfish",
	"org.gradle",
	"org.jboss.modules",
	"org.springframework.boot.loader",
}

type mavenCoordinates struct {
	groupID    string
	artifactID string
}

// mavenGroupID returns the groupId of the archive's own Maven metadata. Shaded
// archives contain the metadata of every bundled artifact, so the archive name
// selects among them.
func mavenGroupID(path string) string {
	reader, ok := openArchive(path)
	if !ok {
		return ""
	}
	defer reader.Close()

	var artifacts []mavenCoordinates
	for _, file := range reader.File {
		if coordinates, ok := mavenCoordinatesFromEntry(filepath.ToSlash(file.Name)); ok {
			artifacts = append(artifacts, coordinates)
		}
	}
	return groupIDMatchingArchive(artifacts, serviceNameFromJar(path))
}

func mavenCoordinatesFromEntry(name string) (mavenCoordinates, bool) {
	coordinates, ok := strings.CutPrefix(name, mavenMetadataPrefix)
	if !ok {
		return mavenCoordinates{}, false
	}
	coordinates, ok = strings.CutSuffix(coordinates, mavenPOMProperties)
	if !ok {
		return mavenCoordinates{}, false
	}
	groupID, artifactID, ok := strings.Cut(coordinates, "/")
	if !ok || groupID == "" || artifactID == "" || strings.Contains(artifactID, "/") {
		return mavenCoordinates{}, false
	}
	return mavenCoordinates{groupID: groupID, artifactID: artifactID}, true
}

// groupIDMatchingArchive picks the artifact named by the archive, such as
// orders-1.2.3.jar for the orders artifact, preferring the longest artifactId.
func groupIDMatchingArchive(artifacts []mavenCoordinates, archiveName string) string {
	var match mavenCoordinates
	for _, artifact := range artifacts {
		named := archiveName == artifact.artifactID || strings.HasPrefix(archiveName, artifact.artifactID+"-")
		if named && len(artifact.artifactID) > len(match.artifactID) {
			match = artifact
		}
	}
	return match.groupID
}

// mainClassFromArgs returns the main class of a Java launch that does not use -jar.
func mainClassFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-m" || arg == "--module":
			if i+1 < len(args) {
				return moduleMainClass(args[i+1])
			}
			return ""
		case strings.HasPrefix(arg, "--module="):
			return moduleMainClass(strings.TrimPrefix(arg, "--module="))
		case IsLauncherValueOption(arg):
			i++
		case arg == "-jar" || strings.HasPrefix(arg, "@"):
			// Argument files hide the rest of the launch, so the main class is unknown.
			return ""
		case strings.HasPrefix(arg, "-"):
		default:
			return arg
		}
	}
	return ""
}

func moduleMainClass(module string) string {
	_, mainClass, _ := strings.Cut(module, "/")
	return mainClass
}

func mainClassNamespace(mainClass string) string {
	separator := strings.LastIndexByte(mainClass, '.')
	if separator < 0 {
		return ""
	}
	javaPackage := mainClass[:separator]
	for _, launcher := range launcherPackages {
		if javaPackage == launcher || strings.HasPrefix(javaPackage, launcher+".") {
			return ""
		}
	}
	return reverseDomainOrganization(javaPackage)
}

// reverseDomainOrganization returns the organization of a reverse-domain name such as
// a Maven groupId or a Java package, for example "acme" for "com.acme.orders".
func reverseDomainOrganization(name string) string {
	labels := strings.Split(strings.ToLower(name), ".")
	if len(labels) < 2 {
		return ""
	}
	for _, label := range labels {
		if !validDomainLabel(label) {
			return ""
		}
	}
	if _, icann := publicsuffix.PublicSuffix(labels[0]); !icann {
		return ""
	}
	// Reverse-domain names such as com.github.<owner> place the owner after the hosting domain.
	if len(labels) > 2 && langtools.IsCodeHostingDomain(labels[1]+"."+labels[0]) {
		return labels[2]
	}

	slices.Reverse(labels)
	return langtools.DomainOrganization(strings.Join(labels, "."))
}

func validDomainLabel(label string) bool {
	return label != "" && !strings.ContainsFunc(label, func(r rune) bool {
		return r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}
