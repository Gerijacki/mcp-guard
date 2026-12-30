package scanner

import (
	"path"
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Calls through a module, handlers.run(x), and names imported from a file that only
// re-exports them are resolved by following the import to a path, not by matching names.

var (
	tsNamespaceRe = regexp.MustCompile(`(?m)^[ \t]*(?:import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*)["'](\.[^"']*)["']`)
	tsNamedRe     = regexp.MustCompile(`(?m)^[ \t]*import\s*\{([^}]*)\}\s*from\s*["'](\.[^"']*)["']`)
	tsStarRe      = regexp.MustCompile(`(?m)^[ \t]*export\s*\*\s*from\s*["'](\.[^"']*)["']`)
	tsReExportRe  = regexp.MustCompile(`(?m)^[ \t]*export\s*\{([^}]*)\}\s*from\s*["'](\.[^"']*)["']`)
	pyImportModRe = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*(?:#.*)?\r?$`)
	pyFromRe      = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^(\n#]+)`)
)

const maxReExports = 3

// stem is the path a file is imported by, without extension.
func stem(f *source.File) string {
	s := strings.TrimSuffix(f.Path, path.Ext(f.Path))
	if f.Language == source.Python && path.Base(s) == "__init__" {
		s = path.Dir(s)
	}
	return s
}

// module is what an imported name stands for when it is a module of the project.
type module struct {
	path  string // TypeScript: the file or directory; Python: the last segments of it
	exact bool   // Python: path is the whole path, as for a relative import
}

// modules returns the project modules that from imports under a name.
func modules(from *source.File) map[string]module {
	out := map[string]module{}
	switch from.Language {
	case source.TypeScript:
		for _, m := range tsNamespaceRe.FindAllStringSubmatch(from.Content, -1) {
			out[m[1]+m[2]] = module{path: path.Join(path.Dir(from.Path), m[3])}
		}
	case source.Python:
		for _, m := range pyImportModRe.FindAllStringSubmatch(from.Content, -1) {
			name := m[2]
			if name == "" {
				name = m[1] // "import a.b" is called a.b.f(), which is not a single name
			}
			out[name] = module{path: strings.ReplaceAll(m[1], ".", "/")}
		}
		for _, m := range pyFromRe.FindAllStringSubmatch(from.Content, -1) {
			pkg := strings.TrimLeft(m[1], ".")
			dots := len(m[1]) - len(pkg)
			base := strings.ReplaceAll(pkg, ".", "/")
			if dots > 0 {
				dir := path.Dir(from.Path)
				for i := 1; i < dots; i++ {
					dir = path.Dir(dir)
				}
				base = path.Join(dir, base)
			}
			for _, item := range strings.Split(strings.Trim(m[2], "() \t\r"), ",") {
				orig, alias, aliased := strings.Cut(strings.TrimSpace(item), " as ")
				if !aliased {
					alias = orig
				}
				if orig = strings.TrimSpace(orig); orig != "" {
					out[strings.TrimSpace(alias)] = module{path: path.Join(base, orig), exact: dots > 0}
				}
			}
		}
	}
	return out
}

// resolveMember finds the function that receiver.name calls when receiver is a module.
func (ix *index) resolveMember(from *source.File, receiver, name string) (*source.File, source.Func, bool) {
	m, ok := ix.modules[from][receiver]
	if !ok {
		return nil, source.Func{}, false
	}
	var found []entry
	if from.Language == source.TypeScript {
		found = ix.exported(m.path, name, 0, map[string]bool{})
	} else {
		for _, e := range ix.byName[key(from.Language, name)] {
			s := stem(e.f)
			if e.fn.Class == "" && (s == m.path || !m.exact && strings.HasSuffix(s, "/"+m.path)) {
				found = append(found, e)
			}
		}
	}
	return only(from, found)
}

// resolveImported follows "import { name } from './x'" to the file that defines name, which
// may be one that x re-exports.
func (ix *index) resolveImported(from *source.File, name string) (*source.File, source.Func, bool) {
	target, ok := ix.named[from][name]
	if !ok {
		return nil, source.Func{}, false
	}
	return only(from, ix.exported(target, name, 0, map[string]bool{}))
}

// namedImports maps each name from imports from the project to the module path it comes
// from.
func namedImports(from *source.File) map[string]string {
	out := map[string]string{}
	if from.Language == source.TypeScript {
		for _, m := range tsNamedRe.FindAllStringSubmatch(from.Content, -1) {
			for _, item := range strings.Split(m[1], ",") {
				out[strings.TrimSpace(item)] = path.Join(path.Dir(from.Path), m[2])
			}
		}
	}
	return out
}

// exported returns the definitions of name that a TypeScript module path offers.
func (ix *index) exported(target, name string, depth int, seen map[string]bool) []entry {
	switch path.Ext(target) {
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		target = strings.TrimSuffix(target, path.Ext(target))
	}
	var out []entry
	for _, p := range []string{target, path.Join(target, "index")} {
		f := ix.byStem[p]
		if f == nil || seen[p] {
			continue
		}
		seen[p] = true
		for _, e := range ix.byName[key(f.Language, name)] {
			if e.f == f && e.fn.Class == "" {
				out = append(out, e)
			}
		}
		if len(out) > 0 || depth >= maxReExports {
			continue
		}
		var next []string
		for _, m := range tsStarRe.FindAllStringSubmatch(f.Content, -1) {
			next = append(next, m[1])
		}
		for _, m := range tsReExportRe.FindAllStringSubmatch(f.Content, -1) {
			if listed(m[1], name) {
				next = append(next, m[2])
			}
		}
		for _, spec := range next {
			out = append(out, ix.exported(path.Join(path.Dir(f.Path), spec), name, depth+1, seen)...)
		}
	}
	return out
}

// listed reports whether name is one of the items of an import or export list.
func listed(list, name string) bool {
	for _, item := range strings.Split(list, ",") {
		if strings.TrimSpace(item) == name {
			return true
		}
	}
	return false
}

// only returns the single definition found in another file.
func only(from *source.File, found []entry) (*source.File, source.Func, bool) {
	if len(found) != 1 || found[0].f == from {
		return nil, source.Func{}, false
	}
	return found[0].f, found[0].fn, true
}
