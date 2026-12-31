package source

import (
	"regexp"
	"strings"
)

var (
	tsSpecifierRe = regexp.MustCompile(`(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*["']([^"'\n]+)["']`)
	pyStatementRe = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)|import[ \t]+([\w.]+))`)
)

// Import is one import statement: the module as written and, for Python, the names taken
// from it.
type Import struct {
	Module string
	Names  []string
	// Local is set when the import can only mean a file of the project.
	Local bool
}

// Imports lists what a TypeScript, JavaScript or Python file imports.
func Imports(f *File) []Import {
	var out []Import
	switch f.Language {
	case TypeScript:
		for _, m := range tsSpecifierRe.FindAllStringSubmatch(f.Code(), -1) {
			spec := m[1]
			// "@/", "~/" and "#" are the usual aliases for a folder of the project.
			local := strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "@/") ||
				strings.HasPrefix(spec, "~/") || strings.HasPrefix(spec, "#")
			out = append(out, Import{Module: spec, Local: local})
		}
	case Python:
		for _, m := range pyStatementRe.FindAllStringSubmatch(f.Code(), -1) {
			if m[3] != "" {
				out = append(out, Import{Module: m[3]})
				continue
			}
			im := Import{Module: m[1], Local: strings.HasPrefix(m[1], ".")}
			for _, n := range strings.Split(strings.Trim(strings.TrimSpace(m[2]), "()"), ",") {
				if fields := strings.Fields(n); len(fields) > 0 {
					im.Names = append(im.Names, fields[0])
				}
			}
			out = append(out, im)
		}
	}
	return out
}

// HasLocalImports reports whether f imports another file of its project for certain.
func HasLocalImports(f *File) bool {
	for _, im := range Imports(f) {
		if im.Local {
			return true
		}
	}
	return false
}
