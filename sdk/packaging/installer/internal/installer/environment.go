package installer

import (
	"fmt"
	"strings"
)

func parseEnvironmentFile(content []byte) ([]string, error) {
	var environment []string
	for number, line := range strings.Split(string(content), "\n") {
		entry, err := parseEnvironmentLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number+1, err)
		}
		if entry != "" {
			environment = append(environment, entry)
		}
	}
	return environment, nil
}

func parseEnvironmentLine(line string) (string, error) {
	if strings.ContainsRune(line, '\r') {
		return "", fmt.Errorf("carriage returns are not supported")
	}
	trimmed := strings.Trim(line, " \t")
	if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
		return "", nil
	}
	if strings.HasSuffix(trimmed, `\`) {
		return "", fmt.Errorf("line continuations are not supported")
	}
	name, rawValue, found := strings.Cut(trimmed, "=")
	if !found || !isEnvironmentName(name) {
		return "", fmt.Errorf("expected NAME=VALUE")
	}
	value, err := parseEnvironmentValue(strings.Trim(rawValue, " \t"))
	if err != nil {
		return "", err
	}
	return name + "=" + value, nil
}

func isEnvironmentName(name string) bool {
	if name == "" || (name[0] >= '0' && name[0] <= '9') {
		return false
	}
	for _, character := range name {
		if !isEnvironmentNameCharacter(character) {
			return false
		}
	}
	return true
}

func isEnvironmentNameCharacter(character rune) bool {
	return character == '_' || (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9')
}

func parseEnvironmentValue(value string) (string, error) {
	switch {
	case strings.HasPrefix(value, "'"):
		return parseSingleQuotedValue(value)
	case strings.HasPrefix(value, `"`):
		return parseDoubleQuotedValue(value)
	case strings.ContainsAny(value, `'"\`):
		return "", fmt.Errorf("quotes and backslashes are only supported in a quoted value")
	}
	return value, nil
}

func parseSingleQuotedValue(value string) (string, error) {
	inner, closed := strings.CutSuffix(value[1:], "'")
	if !closed || strings.Contains(inner, "'") {
		return "", fmt.Errorf("unsupported single-quoted value")
	}
	return inner, nil
}

func parseDoubleQuotedValue(value string) (string, error) {
	inner, closed := strings.CutSuffix(value[1:], `"`)
	if !closed {
		return "", fmt.Errorf("unterminated double-quoted value")
	}
	var unescaped strings.Builder
	for index := 0; index < len(inner); index++ {
		switch {
		case inner[index] == '"':
			return "", fmt.Errorf("unsupported double-quoted value")
		case inner[index] != '\\':
			unescaped.WriteByte(inner[index])
		case index+1 < len(inner) && (inner[index+1] == '\\' || inner[index+1] == '"'):
			index++
			unescaped.WriteByte(inner[index])
		default:
			return "", fmt.Errorf("only \\\\ and \\\" escapes are supported")
		}
	}
	return unescaped.String(), nil
}
