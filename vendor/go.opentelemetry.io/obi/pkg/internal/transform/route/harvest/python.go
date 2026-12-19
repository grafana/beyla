// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest // import "go.opentelemetry.io/obi/pkg/internal/transform/route/harvest"

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/internal/langtools"
	"go.opentelemetry.io/obi/pkg/internal/pythontools"
)

const (
	maxPythonFileBytes = MaxJSFileScanBytes
	maxPythonFiles     = 10_000
	pyLit              = `(?:[rRuU])?(?:"([^"\r\n]*)"|'([^'\r\n]*)')`
	pyObj              = `(?:[A-Za-z_][A-Za-z0-9_]*\.)+`
)

var pySkipDirs = map[string]struct{}{
	".hg":           {},
	".nox":          {},
	".svn":          {},
	".tox":          {},
	".venv":         {},
	"__pycache__":   {},
	"dist-packages": {},
	"env":           {},
	"site-packages": {},
	"venv":          {},
}

func ExtractPythonRoutes(ctx context.Context, fi *exec.FileInfo) (*RouteHarvesterResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if fi == nil {
		return nil, errors.New("python route harvesting requires process file info")
	}

	dirs, err := pythontools.AppDirsForPID(fi.Pid(), fi.ServiceAttrs().EnvVars)
	if err != nil {
		return nil, err
	}
	if !inContainer(fi.Pid()) {
		// On a host, an import root such as /opt/apps can hold other applications.
		dirs.ImportRoots = nil
	}
	return extractPythonProcessRoutes(ctx, rootDirForPID(fi.Pid()), dirs, maxPythonFiles)
}

func inContainer(pid app.PID) bool {
	_, err := container.InfoForPID(pid)
	return err == nil || errors.Is(err, container.ErrUnknownKubeletCgroup)
}

// extractPythonProcessRoutes walks the import roots only when the application
// directory has no routes: an import root can be far larger than the
// application, such as a repository root, and hold code the process never
// serves. All walks share maxFiles.
func extractPythonProcessRoutes(ctx context.Context, root string, dirs pythontools.AppDirs, maxFiles int) (*RouteHarvesterResult, error) {
	e := pythonExtractor{
		routes:       map[string]struct{}{},
		djangoRoutes: map[string][]djangoRoute{},
	}
	walked := map[string]struct{}{}
	kind, err := e.scanAppDir(ctx, root, dirs.App, maxFiles, walked)
	if err != nil {
		return nil, err
	}
	if len(e.routes) > 0 || !slices.ContainsFunc(dirs.ImportRoots, func(dir string) bool { return dir != dirs.App }) {
		return sortedPythonRoutes(ctx, e.routes, kind)
	}
	return e.scanImportRoots(ctx, root, dirs, walked, maxFiles-len(walked))
}

// scanAppDir walks the application directory and resolves its Django includes
// as the harvester always has, recording each file it walks.
func (e *pythonExtractor) scanAppDir(ctx context.Context, root, dir string, maxFiles int, walked map[string]struct{}) (RouteHarvesterResultKind, error) {
	log := slog.With("component", "route.harvester.python")
	aiohttp, err := dependsOnAiohttp(ctx, root, dir)
	if err != nil {
		return PartialRoutes, err
	}
	e.aiohttp = aiohttp
	kind := PartialRoutes
	_, err = walkPythonFiles(ctx, dir, maxFiles, nil, func(path string) error {
		walked[path] = struct{}{}
		if err := e.scanFile(ctx, path); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Debug("error processing file", "file", path, "error", err)
			return nil
		}
		if len(e.djangoRoutes[path]) > 0 {
			kind = CompleteRoutes
		}
		return nil
	})
	if err != nil {
		return PartialRoutes, fmt.Errorf("scan Python directory: %w", err)
	}

	if err := resolveDjangoRoutes(ctx, dir, e.djangoRoutes, e.routes); err != nil {
		return PartialRoutes, err
	}
	return kind, nil
}

// scanImportRoots walks the import roots after the application directory,
// sharing maxFiles across them. Django includes resolve against the import
// roots, in the order Python searches them. The installed package holding the
// launch target is scanned.
func (e *pythonExtractor) scanImportRoots(ctx context.Context, root string, dirs pythontools.AppDirs, walked map[string]struct{}, maxFiles int) (*RouteHarvesterResult, error) {
	log := slog.With("component", "route.harvester.python")
	scanDirs := append([]string{dirs.App}, dirs.ImportRoots...)
	scanRoots, boundaries, err := pythonScanRoots(ctx, scanDirs, dirs.Target)
	if err != nil {
		return nil, err
	}
	// A root inside the application directory can hold files its walk scanned.
	maps.Copy(boundaries, walked)
	remaining := maxFiles
	for _, scanRoot := range scanRoots {
		if scanRoot == dirs.App {
			continue
		}
		if remaining <= 0 {
			break
		}
		aiohttp, err := dependsOnAiohttp(ctx, root, scanRoot)
		if err != nil {
			return nil, err
		}
		e.aiohttp = aiohttp
		scanned, err := walkPythonFiles(ctx, scanRoot, remaining, boundaries, func(path string) error {
			if err := e.scanFile(ctx, path); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				log.Debug("error processing file", "file", path, "error", err)
			}
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("scan Python directory: %w", err)
			}
			log.Debug("error scanning Python import root", "dir", scanRoot, "error", err)
		}
		remaining -= scanned
	}

	djangoRoots, err := resolveImportRootDjangoRoutes(ctx, root, scanDirs, dirs.ImportRoots, e.djangoRoutes, e.routes)
	if err != nil {
		return nil, err
	}
	kind := PartialRoutes
	if slices.ContainsFunc(djangoRoots, func(file string) bool { return langtools.PathWithinBoundary(dirs.App, file) }) {
		kind = CompleteRoutes
	}
	return sortedPythonRoutes(ctx, e.routes, kind)
}

func sortedPythonRoutes(ctx context.Context, routes map[string]struct{}, kind RouteHarvesterResultKind) (*RouteHarvesterResult, error) {
	result := make([]string, 0, len(routes))
	for route := range routes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		result = append(result, route)
	}
	sort.Strings(result)
	return &RouteHarvesterResult{Routes: result, Kind: kind}, nil
}

// pythonScanRoots returns the directories to walk: the application
// directory, dirs[0], first, then the import roots inside it, then the others,
// without duplicates. Installation directories such as site-packages are left
// out, and the packages that the .dist-info metadata of a walked directory
// declares are skipped, except the one holding target: their routes are not
// the application's. Every other root, every left-out directory and every
// skipped package is a boundary that no walk enters, so no file is scanned
// twice and an explicit root is scanned even when an enclosing walk would
// skip it by name.
func pythonScanRoots(ctx context.Context, dirs []string, target string) ([]string, map[string]struct{}, error) {
	var inside, outside []string
	boundaries := map[string]struct{}{}
	for i, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if _, seen := boundaries[dir]; seen {
			continue
		}
		boundaries[dir] = struct{}{}
		if i > 0 && pythonInstallationDir(dir) {
			continue
		}
		if langtools.PathWithinBoundary(dirs[0], dir) {
			inside = append(inside, dir)
		} else {
			outside = append(outside, dir)
		}
		installed, err := installedPythonPackages(ctx, dir)
		if err != nil {
			return nil, nil, err
		}
		for _, pkg := range installed {
			if target == "" || !langtools.PathWithinBoundary(pkg, target) {
				boundaries[pkg] = struct{}{}
			}
		}
	}
	return append(inside, outside...), boundaries, nil
}

func pythonInstallationDir(dir string) bool {
	name := filepath.Base(dir)
	return name == "site-packages" || name == "dist-packages"
}

func installedPythonPackages(ctx context.Context, dir string) ([]string, error) {
	// An unreadable directory holds no installed packages to skip.
	entries, _ := os.ReadDir(dir)
	var installed []string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !entry.IsDir() || !strings.HasSuffix(entry.Name(), ".dist-info") {
			continue
		}
		owned, err := distributionOwnedPaths(ctx, filepath.Join(dir, entry.Name(), "RECORD"))
		if err != nil {
			return nil, err
		}
		for _, path := range owned {
			installed = append(installed, filepath.Join(dir, path))
		}
	}
	return installed, nil
}

func distributionOwnedPaths(ctx context.Context, record string) ([]string, error) {
	file, _ := langtools.OpenMetadataFile(record, maxPythonFileBytes)
	if file == nil {
		return nil, nil
	}
	defer file.Close()

	recorded := map[string]struct{}{}
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, _, _ := strings.Cut(scan.Text(), ",")
		path := filepath.Clean(filepath.FromSlash(entry))
		if entry == "" || filepath.IsAbs(path) || path == ".." || strings.HasPrefix(path, ".."+string(filepath.Separator)) {
			continue
		}
		recorded[path] = struct{}{}
	}

	owned := map[string]struct{}{}
	for path := range recorded {
		if filepath.Ext(path) == ".py" {
			owned[ownedPackageRoot(path, recorded)] = struct{}{}
		}
	}
	return slices.Collect(maps.Keys(owned)), nil
}

func ownedPackageRoot(path string, recorded map[string]struct{}) string {
	parts := strings.Split(path, string(filepath.Separator))
	for i := 1; i < len(parts); i++ {
		packageDir := filepath.Join(parts[:i]...)
		if _, ok := recorded[filepath.Join(packageDir, "__init__.py")]; ok {
			return packageDir
		}
	}
	return path
}

func walkPythonFiles(ctx context.Context, root string, maxFiles int, boundaries map[string]struct{}, fn func(string) error) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	files, err := os.ReadDir(root)
	if err != nil {
		return 0, err
	}
	scanned := 0
	limit := false
	for _, file := range files {
		path := filepath.Join(root, file.Name())
		if err := filepath.Walk(path, func(path string, info os.FileInfo, err error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err != nil {
				return err
			}
			_, boundary := boundaries[path]
			if info.IsDir() {
				if boundary || skipPythonDir(info.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if boundary || !info.Mode().IsRegular() || info.Size() > maxPythonFileBytes || filepath.Ext(path) != ".py" {
				return nil
			}
			scanned++
			if err := fn(path); err != nil {
				return err
			}
			if scanned >= maxFiles {
				limit = true
				return filepath.SkipAll
			}
			return nil
		}); err != nil {
			return scanned, err
		}
		if limit {
			break
		}
	}
	return scanned, ctx.Err()
}

func skipPythonDir(name string) bool {
	if _, ok := skipDirs[name]; ok {
		return true
	}
	_, ok := pySkipDirs[name]
	return ok
}

type pythonExtractor struct {
	routes       map[string]struct{}
	djangoRoutes map[string][]djangoRoute
	aiohttp      bool
}

func (e *pythonExtractor) scanFile(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, _ := langtools.OpenMetadataFile(path, maxPythonFileBytes)
	if file == nil {
		return nil
	}
	defer file.Close()

	var djangoRoutes []djangoRoute
	djangoLists := map[string]*djangoList{}
	djangoAliases := map[string]string{}
	hasDjangoPath := false
	aiohttp := aiohttpFile{enabled: e.aiohttp}
	scanStmt := func(text string) {
		if !aiohttp.scan(text, e.routes) {
			scanPythonStmt(text, e.routes)
		}
		if match := djangoFromImportAliasPattern.FindStringSubmatch(text); match != nil {
			djangoAliases[match[3]] = match[1] + "." + match[2]
		} else if match := djangoImportAliasPattern.FindStringSubmatch(text); match != nil {
			djangoAliases[match[2]] = match[1]
		}
		// Remember the Django path import so subsequent statements can be scanned as Django routes.
		if djangoPathImportPattern.MatchString(text) {
			hasDjangoPath = true
		}
		if hasDjangoPath {
			if assignment, ok := djangoListAssignment(text); ok {
				applyDjangoAssignment(djangoLists, assignment, djangoAliases)
				// Subsequent includes resolve this name through its tracked list.
				delete(djangoAliases, assignment.name)
				return
			}
			djangoRoutes = append(djangoRoutes, scanDjango(text, djangoAliases)...)
		}
	}

	scan := bufio.NewScanner(file)
	var stmt strings.Builder
	depth := 0
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw := scan.Text()
		line := stripHashComment(strings.TrimSpace(raw))
		if line == "" {
			continue
		}

		if stmt.Len() == 0 {
			aiohttp.startStatement(len(raw) - len(strings.TrimLeft(raw, " \t")))
			depth = parenDelta(line)
			startsStmt := startsFastAPI(line) || startsFlask(line) || aiohttp.starts(line) || startsPyramid(line) ||
				djangoImportStart.MatchString(line) ||
				hasDjangoPath && (djangoPathStart.MatchString(line) || djangoI18nStart.MatchString(line) ||
					djangoListAssignmentPattern.MatchString(line))
			if !startsStmt || depth <= 0 {
				scanStmt(line)
				continue
			}
			stmt.WriteString(line)
			continue
		}

		stmt.WriteByte(' ')
		stmt.WriteString(line)
		depth += parenDelta(line)
		if depth <= 0 {
			scanStmt(stmt.String())
			stmt.Reset()
			depth = 0
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	for name, list := range djangoLists {
		for _, declaration := range list.routes {
			if err := ctx.Err(); err != nil {
				return err
			}
			declaration.listName = name
			djangoRoutes = append(djangoRoutes, declaration)
		}
	}
	e.djangoRoutes[path] = djangoRoutes
	return ctx.Err()
}

func scanPythonStmt(stmt string, routes map[string]struct{}) {
	scanFastAPI(stmt, routes)
	scanFlask(stmt, routes)
	scanPyramid(stmt, routes)
}

// parenDelta returns opening minus closing parentheses and square brackets on a
// line, ignoring quoted text and comments.
func parenDelta(line string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(line); i++ {
		if quote != 0 {
			switch line[i] {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch line[i] {
		case '\'', '"':
			quote = line[i]
		case '#':
			return depth
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		}
	}
	return depth
}

// pyDelimitedEnd finds the matching delimiter for a call or list starting at open.
// Delimiters inside quoted strings are part of the argument value.
func pyDelimitedEnd(stmt string, open int) int {
	opening, closing := stmt[open], byte(')')
	if opening == '[' {
		closing = ']'
	}
	depth := 0
	var quote byte
	for i := open; i < len(stmt); i++ {
		if quote != 0 {
			switch stmt[i] {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch stmt[i] {
		case '\'', '"':
			quote = stmt[i]
		case opening:
			depth++
		case closing:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// unescapePython decodes a non-raw string literal. It returns false for escapes
// that Python interprets other than backslashes and quotes.
func unescapePython(literal string) (string, bool) {
	if !strings.Contains(literal, `\`) {
		return literal, true
	}

	var decoded strings.Builder
	for i := 0; i < len(literal); i++ {
		if literal[i] != '\\' {
			decoded.WriteByte(literal[i])
			continue
		}
		if i+1 == len(literal) {
			return "", false
		}
		i++
		switch char := literal[i]; {
		case char == '\\' || char == '\'' || char == '"':
			decoded.WriteByte(char)
		case strings.IndexByte("abfnrtvxuUN01234567", char) >= 0:
			return "", false
		default:
			decoded.WriteByte('\\')
			decoded.WriteByte(char)
		}
	}
	return decoded.String(), true
}

func addPyMatch(routes map[string]struct{}, re *regexp.Regexp, line string) {
	match := re.FindStringSubmatch(line)
	for i := 1; i < len(match); i++ {
		if strings.HasPrefix(match[i], "/") {
			routes[match[i]] = struct{}{}
			return
		}
	}
}
