package scanner

import (
	"path"
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/rules"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// index maps function names to their definitions across all scanned code files, so that a
// tool calling a helper from another module can be followed into it.
//
// A call is only resolved when it is unambiguous: exactly one definition of the name exists
// in the whole scan, and the calling file shows it knows the other file (an import naming the
// module for Python and TypeScript, the same directory for Go packages).
type index struct {
	byName map[string][]entry
	goPath map[string]string       // directory -> Go import path
	byStem map[string]*source.File // TypeScript files by import path
	// Python files by import path and by its last part.
	pyByStem map[string]*source.File
	pySuffix map[string][]*source.File
	// What each file imports, read while the index is built: resolve runs for several files at
	// once and must not write to any of them.
	modules map[*source.File]map[string]module
	named   map[*source.File]map[string]string
}

type entry struct {
	f  *source.File
	fn source.Func
}

func buildIndex(files []*source.File) *index {
	ix := &index{byName: map[string][]entry{}, goPath: goImportPaths(files), byStem: map[string]*source.File{},
		pyByStem: map[string]*source.File{}, pySuffix: map[string][]*source.File{},
		modules: map[*source.File]map[string]module{}, named: map[*source.File]map[string]string{}}
	for _, f := range files {
		if !f.Language.IsCode() {
			continue
		}
		if f.Language == source.TypeScript {
			ix.byStem[stem(f)] = f
		}
		if f.Language == source.Python {
			ix.pyByStem[stem(f)] = f
			ix.pySuffix[path.Base(stem(f))] = append(ix.pySuffix[path.Base(stem(f))], f)
		}
		ix.modules[f], ix.named[f] = modules(f), namedImports(f)
		handlers := map[[2]int]bool{}
		for _, t := range f.Tools {
			handlers[[2]int{t.BodyFrom, t.BodyTo}] = true
		}
		for _, fn := range f.Funcs {
			if handlers[[2]int{fn.BodyFrom, fn.BodyTo}] {
				continue // an MCP handler is analyzed as a tool already
			}
			for _, name := range rules.FuncNames(fn) {
				k := key(f.Language, name)
				ix.byName[k] = append(ix.byName[k], entry{f, fn})
			}
		}
	}
	return ix
}

func key(lang source.Language, name string) string { return string(lang) + "|" + name }

// resolve implements rules.Resolver.
func (ix *index) resolve(from *source.File, name string) (*source.File, source.Func, bool) {
	if receiver, member, ok := strings.Cut(name, rules.MemberSeparator); ok {
		return ix.resolveMember(from, receiver, member)
	}
	defs := ix.byName[key(from.Language, name)]
	if len(defs) > 1 && !strings.Contains(name, ".") && rules.ImportsName(from, name) {
		defs = functionsOnly(defs)
	}
	if len(defs) == 0 && from.Language == source.Python {
		return ix.resolveAlias(from, name)
	}
	if len(defs) != 1 || defs[0].f == from {
		return ix.resolveImported(from, name)
	}
	e := defs[0]
	if !ix.related(from, e.f) && !importsClass(from, name) {
		return ix.resolveImported(from, name)
	}
	return e.f, e.fn, true
}

// functionsOnly leaves out the methods, which a bare imported name cannot mean.
func functionsOnly(defs []entry) []entry {
	var out []entry
	for _, e := range defs {
		if e.fn.Class == "" {
			out = append(out, e)
		}
	}
	return out
}

// importsClass reports whether name is Class.method and from imports Class by name. The class
// may come through an index file that re-exports it, so its module need not be mentioned.
func importsClass(from *source.File, name string) bool {
	class, _, ok := strings.Cut(name, ".")
	if !ok || from.Language == source.Go || !strings.Contains(from.Content, class) {
		return false
	}
	return importRe(from.Language, class).MatchString(from.Content)
}

// importRe matches an import of name from the project itself.
func importRe(lang source.Language, name string) *regexp.Regexp {
	if lang == source.Python {
		return regexp.MustCompile(`(?m)^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]+(?:\([^)]*|[^(\n]*)\b` + regexp.QuoteMeta(name) + `\b`)
	}
	return regexp.MustCompile(`(?m)^[ \t]*import\s[^;'"]*\b` + regexp.QuoteMeta(name) + `\b[^;'"]*\sfrom\s*["']\.`)
}

// resolveAlias follows "from module import original as name" to the one definition of
// original in a file named after module.
func (ix *index) resolveAlias(from *source.File, name string) (*source.File, source.Func, bool) {
	if !strings.Contains(from.Content, " as "+name) {
		return nil, source.Func{}, false
	}
	re := regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(?:\([^)#]*?|[^\n#]*?)\b(\w+)[ \t]+as[ \t]+` + regexp.QuoteMeta(name) + `\b`)
	m := re.FindStringSubmatch(from.Content)
	if m == nil {
		return nil, source.Func{}, false
	}
	module := m[1][strings.LastIndex(m[1], ".")+1:]
	var found []entry
	for _, e := range ix.byName[key(from.Language, m[2])] {
		if e.f != from && moduleName(e.f) == module {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		return nil, source.Func{}, false
	}
	return found[0].f, found[0].fn, true
}

// moduleName is the name a file is imported by.
func moduleName(f *source.File) string {
	base := strings.TrimSuffix(path.Base(f.Path), path.Ext(f.Path))
	if base == "__init__" || base == "index" {
		base = path.Base(path.Dir(f.Path))
	}
	return base
}

// related reports whether from plausibly imports to.
func (ix *index) related(from, to *source.File) bool {
	if from.Language == source.Go {
		// Same package directory, or an import of that package. Two path segments are required
		// so that a local "http" directory is not taken for net/http.
		dir := path.Dir(to.Path)
		if path.Dir(from.Path) == dir {
			return true
		}
		if imported := ix.goPath[dir]; imported != "" {
			return strings.Contains(from.Content, `"`+imported+`"`)
		}
		parent := path.Base(path.Dir(dir))
		return parent != "." && parent != "/" && strings.Contains(from.Content, "/"+parent+"/"+path.Base(dir)+`"`)
	}
	base := moduleName(to)
	return base != "" && base != "." && strings.Contains(from.Content, base)
}
