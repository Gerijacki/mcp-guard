package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// self._api().run(x): the class of the object is the one _api is annotated to return. Nothing
// is guessed when it has no annotation.
var factoryCallRe = regexp.MustCompile(`(?:^|[^\w$.])(?:self|cls)\.([A-Za-z_]\w*)\(\)\s*\.\s*([A-Za-z_]\w*)\s*\(`)

// lookup finds the function called name from the file from, which is the analyzed file unless
// the name was read elsewhere. origin is nil for a function of the analyzed file.
func (h *helperState) lookup(from *source.File, name string) (origin *source.File, fn source.Func, ok bool) {
	if from == h.file {
		if fn, ok = h.funcs[name]; ok {
			return nil, fn, true
		}
	}
	if h.resolve == nil {
		return nil, source.Func{}, false
	}
	return h.resolve(from, name)
}

// classAndBases is class followed by the classes it derives from, as far as f declares them.
func classAndBases(f *source.File, class string) []string {
	out, seen := []string{class}, map[string]bool{class: true}
	for i := 0; i < len(out); i++ {
		for _, c := range f.Classes {
			if c.Name != out[i] {
				continue
			}
			for _, b := range c.Bases {
				if !seen[b] {
					seen[b], out = true, append(out, b)
				}
			}
		}
	}
	return out
}

// factoryCalls finds the calls on the result of a method of the current class, as
// (name, offset of "(", file the class name was read in).
func (h *helperState) factoryCalls(stmt, current string) (names []string, parens []int, froms []*source.File) {
	if current == "" || h.file.Language != source.Python {
		return nil, nil, nil
	}
	for _, m := range callMatches(factoryCallRe, stmt) {
		factory, method := stmt[m[2]:m[3]], stmt[m[4]:m[5]]
		for _, class := range classAndBases(h.file, current) {
			origin, fn, ok := h.lookup(h.file, class+"."+factory)
			if !ok {
				continue
			}
			if fn.Returns != "" {
				if origin == nil {
					origin = h.file
				}
				names, parens, froms = append(names, fn.Returns+"."+method), append(parens, m[1]-1), append(froms, origin)
			}
			break // the first class that has the factory is the one that runs
		}
	}
	return names, parens, froms
}

// ImportsName reports whether the Python file f imports name from a module, so that calling
// it bare means that function and never a method.
func ImportsName(f *source.File, name string) bool {
	if f.Language != source.Python || !strings.Contains(f.Content, name) {
		return false
	}
	return regexp.MustCompile(`(?m)^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]+(?:\([^)]*|[^(\n]*)\b` + regexp.QuoteMeta(name) + `\b`).MatchString(f.Content)
}
