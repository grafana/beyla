package installer

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"
)

func splitPreloadLine(line string) (entries []string, comment string) {
	code := line
	if index := strings.IndexByte(line, '#'); index >= 0 {
		code, comment = line[:index], line[index:]
	}
	return strings.FieldsFunc(code, isPreloadSeparator), comment
}

func isPreloadSeparator(character rune) bool {
	return unicode.IsSpace(character) || character == ':'
}

func preloadEntries(content string) []string {
	var all []string
	for _, line := range strings.Split(content, "\n") {
		entries, _ := splitPreloadLine(line)
		all = append(all, entries...)
	}
	return all
}

func containsPreloadEntry(content, entry string) bool {
	return slices.Contains(preloadEntries(content), entry)
}

func withPreloadEntry(content, entry string) string {
	if containsPreloadEntry(content, entry) {
		return content
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content + entry + "\n"
}

func withoutPreloadEntry(content, entry string) string {
	var kept []string
	for _, line := range strings.Split(content, "\n") {
		entries, comment := splitPreloadLine(line)
		remaining := slices.DeleteFunc(slices.Clone(entries), func(candidate string) bool { return candidate == entry })
		if len(remaining) == len(entries) {
			kept = append(kept, line)
			continue
		}
		if rebuilt := strings.TrimSpace(strings.Join(append(remaining, comment), " ")); rebuilt != "" {
			kept = append(kept, rebuilt)
		}
	}
	return strings.Join(kept, "\n")
}

func updatePreloadFile(path string, change func(string) string) error {
	current, err := readFileIfPresent(path)
	if err != nil {
		return err
	}
	updated := change(string(current))
	if updated == string(current) {
		return nil
	}
	if isSymlink(path) {
		return fmt.Errorf("%s is a symbolic link and is left as it is; add or remove the injector entry in its target yourself", path)
	}
	if strings.TrimSpace(updated) == "" {
		return os.Remove(path)
	}
	return writeFileAtomically(path, []byte(updated), 0o644)
}

func addPreloadEntry(host Host) error {
	return updatePreloadFile(host.PreloadFile(), func(content string) string {
		return withPreloadEntry(content, host.InjectorLibraryPath())
	})
}

func removePreloadEntry(host Host) error {
	return updatePreloadFile(host.PreloadFile(), func(content string) string {
		return withoutPreloadEntry(content, host.InjectorLibraryPath())
	})
}
