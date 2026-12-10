package installer

import (
	"os"
	"strings"
)

func containsPreloadEntry(content, entry string) bool {
	for _, line := range strings.Split(content, "\n") {
		for _, field := range strings.Fields(line) {
			if field == entry {
				return true
			}
		}
	}
	return false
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
		fields := strings.Fields(line)
		remaining := withoutField(fields, entry)
		switch {
		case len(remaining) == len(fields):
			kept = append(kept, line)
		case len(remaining) > 0:
			kept = append(kept, strings.Join(remaining, " "))
		}
	}
	return strings.Join(kept, "\n")
}

func withoutField(fields []string, unwanted string) []string {
	var remaining []string
	for _, field := range fields {
		if field != unwanted {
			remaining = append(remaining, field)
		}
	}
	return remaining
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
