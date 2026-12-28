package source

import (
	"path"
	"strings"
)

// ShebangLanguage returns the language of a script from its "#!" line, for files without an
// extension, or Unknown.
func ShebangLanguage(head []byte) Language {
	line, _, _ := strings.Cut(string(head), "\n")
	rest, ok := strings.CutPrefix(line, "#!")
	if !ok {
		return Unknown
	}
	for _, field := range strings.Fields(rest) {
		name := path.Base(field)
		if name == "env" || strings.HasPrefix(name, "-") || strings.Contains(name, "=") {
			continue // "/usr/bin/env -S VAR=1 python3"
		}
		switch {
		case strings.HasPrefix(name, "python"), name == "uv":
			return Python
		case name == "node", name == "nodejs", name == "bun", name == "deno", name == "tsx", name == "ts-node":
			return TypeScript
		}
		return Unknown
	}
	return Unknown
}
