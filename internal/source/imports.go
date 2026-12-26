package source

import (
	"regexp"
	"strings"
)

// Import aliases. Rules match sinks by their canonical spelling (subprocess.run, exec,
// readFile), so `from subprocess import run` or `import { exec as run }` would hide them.
// Statements are rewritten to the canonical spelling once, before any rule reads them.

// aliasTable maps a local name to its canonical spelling.
type aliasTable struct {
	calls   map[string]string // used as name(...)
	modules map[string]string // used as name.member
}

// pyModules are the modules whose functions the rules match by their dotted name.
const pyModules = `subprocess|os|asyncio|shlex|pickle|yaml|marshal|dill|joblib|shutil|requests|httpx`

var (
	pyFromRe   = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+(` + pyModules + `)[ \t]+import[ \t]+(\([^)]*\)|[^\n(]+)`)
	pyImportRe = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([^\n;]+)`)
	pyModuleRe = regexp.MustCompile(`^(?:` + pyModules + `)$`)

	tsNamedRe   = regexp.MustCompile(`(?m)^[ \t]*import[ \t]*\{([^}]*)\}[ \t]*from[ \t]*["'](?:node:)?(child_process|fs|fs/promises)["']`)
	tsRequireRe = regexp.MustCompile(`(?m)^[ \t]*(?:const|let|var)[ \t]*\{([^}]*)\}[ \t]*=[ \t]*require\([ \t]*["'](?:node:)?(child_process|fs|fs/promises)["']`)
	tsModuleRe  = regexp.MustCompile(`(?m)^[ \t]*(?:import[ \t]+(?:\*[ \t]*as[ \t]+)?([\w$]+)[ \t]+from[ \t]*|(?:const|let|var)[ \t]+([\w$]+)[ \t]*=[ \t]*require\([ \t]*)["'](?:node:)?child_process["']`)
	tsPromiseRe = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([\w$]+)[ \t]*=[ \t]*(?:util\.)?promisify\([ \t]*(?:child_process\.|cp\.)?([\w$]+)[ \t]*\)`)

	aliasIdentRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)

func (t *aliasTable) call(local, canonical string) {
	if local != "" && local != canonical {
		t.calls[local] = canonical
	}
}

// importedName splits "a as b" (Python, ES modules) or "a: b" (require) into (a, b).
func importedName(spec string) (string, string) {
	f := strings.Fields(strings.ReplaceAll(spec, ":", " as "))
	switch {
	case len(f) == 1:
		return f[0], f[0]
	case len(f) == 3 && f[1] == "as":
		return f[0], f[2]
	}
	return "", ""
}

func (f *File) buildAliases() *aliasTable {
	t := &aliasTable{calls: map[string]string{}, modules: map[string]string{}}
	code, skeleton := f.Code(), f.Skeleton()
	// each visits the matches of re that start in code, not inside a string literal.
	each := func(re *regexp.Regexp, fn func(m []string)) {
		for _, loc := range re.FindAllStringSubmatchIndex(code, -1) {
			at := SkipSpace(code, loc[0])
			if at >= len(skeleton) || skeleton[at] != code[at] {
				continue
			}
			m := make([]string, len(loc)/2)
			for i := range m {
				if loc[2*i] >= 0 {
					m[i] = code[loc[2*i]:loc[2*i+1]]
				}
			}
			fn(m)
		}
	}
	switch f.Language {
	case Python:
		each(pyFromRe, func(m []string) {
			for _, spec := range strings.Split(strings.Trim(m[2], "()"), ",") {
				if name, local := importedName(spec); name != "" && name != "path" {
					t.call(local, m[1]+"."+name)
				}
			}
		})
		each(pyImportRe, func(m []string) {
			for _, spec := range strings.Split(m[1], ",") {
				if name, local := importedName(spec); name != local && pyModuleRe.MatchString(name) {
					t.modules[local] = name
				}
			}
		})
	case TypeScript:
		named := func(m []string) {
			for _, spec := range strings.Split(m[1], ",") {
				if name, local := importedName(spec); name != "" {
					t.call(local, name)
				}
			}
		}
		each(tsNamedRe, named)
		each(tsRequireRe, named)
		each(tsModuleRe, func(m []string) {
			if local := m[1] + m[2]; local != "child_process" {
				t.modules[local] = "child_process"
			}
		})
		each(tsPromiseRe, func(m []string) {
			target := m[2]
			if c, ok := t.calls[target]; ok {
				target = c
			}
			if target == "exec" || target == "execFile" {
				t.call(m[1], target)
			}
		})
	}
	f.dropShadowed(t)
	return t
}

// dropShadowed removes aliases that a function or parameter of the file redefines.
func (f *File) dropShadowed(t *aliasTable) {
	drop := func(names ...string) {
		for _, n := range names {
			delete(t.calls, n)
			delete(t.modules, n)
		}
	}
	for _, fn := range f.Funcs {
		drop(fn.Name)
		drop(fn.Params...)
	}
	for _, tool := range f.Tools {
		drop(tool.Params...)
	}
}

// Published npm packages are often TypeScript compiled to CommonJS, which spells imported
// calls as (0, child_process_1.exec)(cmd) and default imports as node_fetch_1.default(url).
var (
	cjsCallRe    = regexp.MustCompile(`\(0,[ \t]*([\w$]+(?:\.[\w$]+)+)\)`)
	cjsDefaultRe = regexp.MustCompile(`\b(node_fetch|axios)_\d+\.default\b`)
)

func uncompile(stmt string) string {
	if strings.Contains(stmt, "(0,") {
		stmt = cjsCallRe.ReplaceAllString(stmt, "$1")
	}
	if strings.Contains(stmt, ".default") {
		stmt = cjsDefaultRe.ReplaceAllStringFunc(stmt, func(m string) string {
			if strings.HasPrefix(m, "axios") {
				return "axios"
			}
			return "fetch"
		})
	}
	return stmt
}

// canonicalize rewrites the imported aliases used in stmt to their canonical spelling.
// Attribute names (obj.run) and the contents of strings are left alone.
func (f *File) canonicalize(stmt string) string {
	if f.Language == TypeScript {
		stmt = uncompile(stmt)
	}
	if f.aliases == nil {
		f.aliases = f.buildAliases()
	}
	t := f.aliases
	if len(t.calls) == 0 && len(t.modules) == 0 {
		return stmt
	}
	masked := MaskStrings(stmt, f.Language)
	var b strings.Builder
	last := 0
	for _, loc := range aliasIdentRe.FindAllStringIndex(masked, -1) {
		if before := strings.TrimRight(masked[:loc[0]], " \t\n"); strings.HasSuffix(before, ".") {
			continue
		}
		next := SkipSpace(masked, loc[1])
		if next >= len(masked) {
			continue
		}
		name, canonical := masked[loc[0]:loc[1]], ""
		switch masked[next] {
		case '(':
			canonical = t.calls[name]
		case '.':
			canonical = t.modules[name]
		}
		if canonical == "" {
			continue
		}
		b.WriteString(stmt[last:loc[0]])
		b.WriteString(canonical)
		last = loc[1]
	}
	if last == 0 {
		return stmt
	}
	b.WriteString(stmt[last:])
	return b.String()
}
