// SPDX-License-Identifier: Apache-2.0

package app

import (
	"fmt"
	"os"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/config"
)

// ConfigCheck loads and validates the config file, returning one
// human-readable line per problem with the line number of the
// offending key. A nil slice means the config is valid.
func ConfigCheck(path string, env func(string) string) ([]string, error) {
	_, err := config.Load(path, env)
	if err == nil {
		return nil, nil
	}
	text, readErr := os.ReadFile(path)
	if readErr != nil {
		return nil, err
	}
	// A YAML parse error already carries "yaml: line N".
	if strings.Contains(err.Error(), "yaml: line") {
		return []string{err.Error()}, nil
	}
	// Validation errors: locate the offending key's line.
	var out []string
	for _, e := range strings.Split(err.Error(), "\n") {
		if e == "" {
			continue
		}
		key := firstConfigKey(e)
		line := findKeyLine(string(text), key)
		out = append(out, fmt.Sprintf("%s:%d: %s", path, line, e))
	}
	return out, nil
}

// firstConfigKey extracts the dotted key path from a validation error
// ("ports.range: lo ..." → "ports.range").
func firstConfigKey(msg string) string {
	if i := strings.Index(msg, ":"); i > 0 {
		return msg[:i]
	}
	return ""
}

// findKeyLine returns the 1-based line of the first occurrence of key
// in the YAML text (approximate: the first line whose trimmed content
// starts with the key's last label).
func findKeyLine(text, key string) int {
	label := key
	if i := strings.LastIndex(key, "."); i >= 0 {
		label = key[i+1:]
	}
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, label+":") {
			return i + 1
		}
	}
	return 1
}
