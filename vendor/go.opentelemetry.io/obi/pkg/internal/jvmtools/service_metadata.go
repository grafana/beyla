// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package jvmtools // import "go.opentelemetry.io/obi/pkg/internal/jvmtools"

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"go.yaml.in/yaml/v3"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/langtools"
)

const (
	maxServiceArchiveBytes  int64 = 256 * 1024 * 1024
	maxServiceResourceBytes int64 = 2 * 1024 * 1024

	springApplicationName    = "spring.application.name"
	springApplicationGroup   = "spring.application.group"
	serviceVersion           = attr.Name("service.version")
	maxPlaceholderExpansions = 32

	bootClassesPrefix = "BOOT-INF/classes/"
	manifestResource  = "META-INF/MANIFEST.MF"
	buildInfoResource = "META-INF/build-info.properties"

	manifestImplementationTitle   = "Implementation-Title"
	manifestImplementationVersion = "Implementation-Version"
	manifestMainClass             = "Main-Class"
	manifestStartClass            = "Start-Class"

	buildInfoVersion = "build.version"
	buildInfoGroup   = "build.group"
)

var (
	rootDirForPID = ebpfcommon.RootDirectoryForPID
	cmdlineForPID = ebpfcommon.CMDLineForPID
	cwdForPID     = ebpfcommon.CWDForPID
)

var springResourceNames = []string{
	"application.properties",
	"application.yml",
	"application.yaml",
	"bootstrap.properties",
	"bootstrap.yml",
	"bootstrap.yaml",
}

// javaApplication holds the launch details of a Java process. The manifest and
// build-info resources are read at most once, and only when a lookup needs them.
type javaApplication struct {
	args        []string
	env         map[string]string
	root        string
	cwd         string
	launch      JavaLaunch
	roots       []ScanRoot
	mainJarPath string

	manifest  func() map[string]string
	buildInfo func() []byte
}

// ResolveServiceMetadata derives missing Java service metadata following the
// OpenTelemetry Java agent resource detectors:
//   - name: Spring application name, then manifest title, then launch JAR name.
//   - version: Spring Boot build-info version, then manifest version.
//   - namespace, only when inferNamespace is set: Spring application group, then the
//     organization of the Spring Boot build-info group, the Maven groupId, or the main
//     class package.
func ResolveServiceMetadata(fileInfo *exec.FileInfo, inferNamespace bool) error {
	if fileInfo == nil {
		return errors.New("java service metadata requires process file info")
	}

	service := fileInfo.ServiceAttrs()
	resolveName := service.UID.Name == ""
	resolveVersion := service.Metadata[serviceVersion] == ""
	resolveNamespace := inferNamespace && service.UID.Namespace == ""
	if !resolveName && !resolveVersion && !resolveNamespace {
		return nil
	}

	application, err := inspectJavaApplication(fileInfo.Pid(), service.EnvVars)
	if err != nil {
		return err
	}

	if resolveName {
		if name := application.serviceName(); name != "" {
			fileInfo.SetAutoServiceName(name)
		}
	}

	if resolveVersion {
		if version := application.serviceVersion(); version != "" {
			service.Metadata[serviceVersion] = version
			fileInfo.SetMetadata(service.Metadata)
		}
	}

	if resolveNamespace {
		fileInfo.SetAutoServiceNamespace(application.serviceNamespace())
	}

	return nil
}

func inspectJavaApplication(pid app.PID, env map[string]string) (*javaApplication, error) {
	_, args, cmdlineErr := cmdlineForPID(pid)
	cwd, cwdErr := cwdForPID(pid)
	if err := errors.Join(cmdlineErr, cwdErr); err != nil {
		return nil, err
	}

	root := rootDirForPID(pid)
	launch := ParseJavaLaunch(args, env)
	application := &javaApplication{
		args:   args,
		env:    env,
		root:   root,
		cwd:    cwd,
		launch: launch,
		roots:  classpathRoots(root, cwd, launch),
	}
	if launch.Jar != "" && len(application.roots) != 0 {
		application.mainJarPath = application.roots[0].Path
	}

	application.manifest = sync.OnceValue(func() map[string]string {
		return manifestAttributes(application.mainJarPath)
	})
	application.buildInfo = sync.OnceValue(func() []byte {
		return readBuildInfo(application.roots)
	})
	return application, nil
}

func (a *javaApplication) serviceName() string {
	if name := a.springProperty(springApplicationName); name != "" {
		return name
	}
	if name := a.manifest()[manifestImplementationTitle]; name != "" {
		return name
	}
	return serviceNameFromJar(a.launch.Jar)
}

func (a *javaApplication) serviceVersion() string {
	if version := propertyValue(a.buildInfo(), buildInfoVersion); version != "" {
		return version
	}
	return a.manifest()[manifestImplementationVersion]
}

func (a *javaApplication) serviceNamespace() string {
	if group := a.springProperty(springApplicationGroup); group != "" {
		return group
	}
	if namespace := reverseDomainOrganization(propertyValue(a.buildInfo(), buildInfoGroup)); namespace != "" {
		return namespace
	}
	if namespace := reverseDomainOrganization(a.mavenGroupID()); namespace != "" {
		return namespace
	}
	return mainClassNamespace(a.mainClass())
}

// springProperty follows the precedence of the OpenTelemetry Java agent
// SpringBootServiceNameDetector: program arguments, system properties, the
// environment, configuration files in the working directory, and then
// configuration files on the classpath.
func (a *javaApplication) springProperty(key string) string {
	if value := springPropertyFromProgramArgs(a.args, key, a.env); value != "" {
		return value
	}
	if value := springPropertyFromSystemProperties(a.args, key, a.env); value != "" {
		return value
	}
	if value, _ := resolvePlaceholders(a.env[springEnvVarName(key)], a.env); value != "" {
		return value
	}
	if value := springPropertyFromCurrentDirectory(a.root, a.cwd, key, a.env); value != "" {
		return value
	}
	return springPropertyFromClasspath(a.roots, key, a.env)
}

func (a *javaApplication) mavenGroupID() string {
	if a.mainJarPath == "" {
		return ""
	}
	return mavenGroupID(a.mainJarPath)
}

func (a *javaApplication) mainClass() string {
	if a.launch.Jar == "" {
		return mainClassFromArgs(a.args)
	}
	manifest := a.manifest()
	return cmp.Or(manifest[manifestStartClass], manifest[manifestMainClass])
}

func springPropertyFromProgramArgs(args []string, key string, env map[string]string) string {
	prefix := "--" + key + "="
	for _, arg := range args {
		value, ok := strings.CutPrefix(arg, prefix)
		if !ok {
			continue
		}
		if resolved, ok := resolvePlaceholders(value, env); ok {
			return resolved
		}
	}
	return ""
}

func springPropertyFromSystemProperties(args []string, key string, env map[string]string) string {
	prefix := "-D" + key + "="
	var value string
	for _, arg := range args {
		if after, ok := strings.CutPrefix(arg, prefix); ok {
			value = after
		}
	}
	resolved, _ := resolvePlaceholders(value, env)
	return resolved
}

func springPropertyFromCurrentDirectory(root, cwd, key string, env map[string]string) string {
	for _, name := range springResourceNames[:3] {
		path, ok := langtools.ResolveProcessPath(root, cwd, name)
		if !ok {
			continue
		}
		data, ok := readRegularFile(path)
		if !ok {
			continue
		}
		if value := springPropertyFromResource(name, data, key, env); value != "" {
			return value
		}
	}
	return ""
}

func springPropertyFromClasspath(roots []ScanRoot, key string, env map[string]string) string {
	for _, resourceName := range springResourceNames {
		for _, root := range roots {
			data, ok := readClasspathResource(root, resourceName)
			if !ok {
				continue
			}
			if value := springPropertyFromResource(resourceName, data, key, env); value != "" {
				return value
			}
		}
	}
	return ""
}

func springPropertyFromResource(name string, data []byte, key string, env map[string]string) string {
	var value string
	if strings.HasSuffix(name, ".properties") {
		value = propertyValue(data, key)
	} else {
		value = yamlNestedValue(data, key)
	}
	resolved, _ := resolvePlaceholders(value, env)
	return resolved
}

func readClasspathResource(root ScanRoot, name string) ([]byte, bool) {
	if root.Directory {
		return readDirectoryResource(root.Path, name)
	}
	return readArchiveResource(root.Path, name)
}

// readDirectoryResource rejects symlinks in every component of name, because a
// symlinked parent such as META-INF could point outside the process root.
func readDirectoryResource(dir, name string) ([]byte, bool) {
	if langtools.PathHasSymlink(dir, filepath.FromSlash(name)) {
		return nil, false
	}
	return readRegularFile(filepath.Join(dir, name))
}

func readRegularFile(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	// We shouldn't have a symlink here, but we check to avoid escaping the root folder
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() > maxServiceResourceBytes {
		return nil, false
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxServiceResourceBytes+1))
	return data, err == nil && int64(len(data)) <= maxServiceResourceBytes
}

func readArchiveResource(path, name string) ([]byte, bool) {
	reader, ok := openArchive(path)
	if !ok {
		return nil, false
	}
	defer reader.Close()

	bootLayout := false
	var rootEntry *zip.File
	var bootEntry *zip.File
	for _, file := range reader.File {
		entryName := filepath.ToSlash(file.Name)
		if strings.HasPrefix(entryName, bootClassesPrefix) {
			bootLayout = true
		}
		switch entryName {
		case name:
			rootEntry = file
		case bootClassesPrefix + name:
			bootEntry = file
		}
	}
	if bootLayout {
		return readZipEntry(bootEntry)
	}
	return readZipEntry(rootEntry)
}

// readFirstArchiveEntry returns the first of the named entries present in the archive.
func readFirstArchiveEntry(path string, names ...string) ([]byte, bool) {
	reader, ok := openArchive(path)
	if !ok {
		return nil, false
	}
	defer reader.Close()

	for _, name := range names {
		for _, file := range reader.File {
			if filepath.ToSlash(file.Name) == name {
				return readZipEntry(file)
			}
		}
	}
	return nil, false
}

// readBuildInfo returns the first Spring Boot build-info.properties on the classpath.
// Spring Boot can package it at the archive root or with the application classes.
func readBuildInfo(roots []ScanRoot) []byte {
	for _, root := range roots {
		var data []byte
		var ok bool
		if root.Directory {
			data, ok = readDirectoryResource(root.Path, buildInfoResource)
		} else {
			data, ok = readFirstArchiveEntry(root.Path, buildInfoResource, bootClassesPrefix+buildInfoResource)
		}
		if ok {
			return data
		}
	}
	return nil
}

func manifestAttributes(path string) map[string]string {
	if path == "" {
		return map[string]string{}
	}
	data, ok := readFirstArchiveEntry(path, manifestResource)
	if !ok {
		return map[string]string{}
	}
	return parseManifest(data)
}

func openArchive(path string) (*zip.ReadCloser, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxServiceArchiveBytes {
		return nil, false
	}
	reader, err := zip.OpenReader(path)
	return reader, err == nil
}

func readZipEntry(file *zip.File) ([]byte, bool) {
	if file == nil || file.UncompressedSize64 > uint64(maxServiceResourceBytes) {
		return nil, false
	}
	reader, err := file.Open()
	if err != nil {
		return nil, false
	}
	defer reader.Close()

	data, err := io.ReadAll(io.LimitReader(reader, maxServiceResourceBytes+1))
	return data, err == nil && int64(len(data)) <= maxServiceResourceBytes
}

// parseManifest returns the main section attributes of a JAR manifest.
func parseManifest(data []byte) map[string]string {
	values := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1024), int(maxServiceResourceBytes))
	var key string
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			break
		}
		if strings.HasPrefix(line, " ") && key != "" {
			values[key] += strings.TrimPrefix(line, " ")
			continue
		}
		separator := strings.IndexByte(line, ':')
		if separator < 1 {
			key = ""
			continue
		}
		key = line[:separator]
		values[key] = strings.TrimPrefix(line[separator+1:], " ")
	}
	return values
}

func propertyValue(data []byte, wanted string) string {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1024), int(maxServiceResourceBytes))
	var logical string
	var value string
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if logical != "" {
			line = strings.TrimLeftFunc(line, unicode.IsSpace)
		}
		logical += line
		if trailingBackslashes(logical)%2 == 1 {
			logical = strings.TrimSuffix(logical, "\\")
			continue
		}
		key, candidate, ok := splitProperty(logical)
		logical = ""
		if ok && unescapeProperty(key) == wanted {
			value = unescapeProperty(candidate)
		}
	}
	return value
}

func splitProperty(line string) (string, string, bool) {
	line = strings.TrimLeftFunc(line, unicode.IsSpace)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
		return "", "", false
	}

	escaped := false
	separator := len(line)
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '=' || r == ':' || unicode.IsSpace(r) {
			separator = i
			break
		}
	}

	key := line[:separator]
	remaining := strings.TrimLeftFunc(line[separator:], unicode.IsSpace)
	if strings.HasPrefix(remaining, "=") || strings.HasPrefix(remaining, ":") {
		remaining = strings.TrimLeftFunc(remaining[1:], unicode.IsSpace)
	}
	return key, remaining, key != ""
}

func trailingBackslashes(value string) int {
	count := 0
	for i := len(value) - 1; i >= 0 && value[i] == '\\'; i-- {
		count++
	}
	return count
}

func unescapeProperty(value string) string {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' || i+1 >= len(value) {
			out.WriteByte(value[i])
			continue
		}
		i++
		switch value[i] {
		case 't':
			out.WriteByte('\t')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 'f':
			out.WriteByte('\f')
		case 'u':
			if i+4 < len(value) {
				if decoded, err := strconv.ParseUint(value[i+1:i+5], 16, 16); err == nil {
					out.WriteRune(rune(decoded))
					i += 4
					continue
				}
			}
			out.WriteByte('u')
		default:
			out.WriteByte(value[i])
		}
	}
	return out.String()
}

// yamlNestedValue returns the first string found at the nested path of a dotted key,
// for example spring: application: name: for "spring.application.name".
func yamlNestedValue(data []byte, key string) string {
	path := strings.Split(key, ".")
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var document map[string]any
		if err := decoder.Decode(&document); err != nil {
			return ""
		}
		if value, ok := nestedValue(document, path).(string); ok {
			return value
		}
	}
}

func nestedValue(document map[string]any, path []string) any {
	var value any = document
	for _, field := range path {
		node, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = node[field]
	}
	return value
}

func resolvePlaceholders(value string, env map[string]string) (string, bool) {
	if value == "" {
		return "", false
	}

	for range maxPlaceholderExpansions {
		start := strings.Index(value, "${")
		if start == -1 {
			return value, value != ""
		}

		if len(value) <= start+2 {
			return "", false
		}

		endOffset := strings.IndexByte(value[start+2:], '}')
		if endOffset == -1 {
			return "", false
		}

		end := start + 2 + endOffset
		expression := value[start+2 : end]
		key, fallback, hasFallback := strings.Cut(expression, ":")
		replacement, ok := lookupSpringEnvironment(env, key)
		if !ok {
			if !hasFallback {
				return "", false
			}
			replacement = fallback
		}
		value = value[:start] + replacement + value[end+1:]
	}
	return "", false
}

func springEnvVarName(key string) string {
	var sb strings.Builder
	for _, r := range key {
		switch r {
		case '.':
			sb.WriteByte('_')
		case '-':
		default:
			sb.WriteRune(unicode.ToUpper(r))
		}
	}

	return sb.String()
}

func lookupSpringEnvironment(env map[string]string, key string) (string, bool) {
	if value, ok := env[key]; ok {
		return value, true
	}

	envName := springEnvVarName(key)

	value, ok := env[envName]
	return value, ok
}

func serviceNameFromJar(path string) string {
	name := filepath.Base(path)
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		name = name[:dot]
	}
	return name
}
