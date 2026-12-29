package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// URL builders: a function such as `itemPath(projectId)` that only ever returns a URL on a
// host the server wrote. Its result is not a model-chosen destination, whatever it is given.

// fixedURL stands for the result of a URL builder.
const fixedURL = `"https://fixed.invalid/"`

var (
	returnRe = regexp.MustCompile(`^return\b\s*([\s\S]*?);?$`)
	// url += "/notes", url += `?page=${n}`: appending after the host.
	appendsPathRe = regexp.MustCompile("^[fFrRbB]{0,2}[\"'`][/?&#]")
)

type urlBuilders struct {
	f     *source.File
	funcs map[string]source.Func
	fixed map[string]bool // memoized answers, by function name
}

func urlBuildersOf(f *source.File) *urlBuilders {
	if b, ok := f.Cache["urlBuilders"].(*urlBuilders); ok {
		return b
	}
	b := &urlBuilders{f: f, funcs: localFuncs(f), fixed: map[string]bool{}}
	if f.Cache == nil {
		f.Cache = map[string]any{}
	}
	f.Cache["urlBuilders"] = b
	return b
}

// mask replaces the calls to URL builders in expr with a literal URL.
func (b *urlBuilders) mask(expr string) string {
	if len(b.funcs) == 0 {
		return expr
	}
	return maskCalls(b.f, expr, fixedURL, b.isBuilder)
}

// maskCalls replaces with literal the calls in expr, on this or self or bare, to the functions
// that match accepts.
func maskCalls(f *source.File, expr, literal string, match func(name string) bool) string {
	if !strings.Contains(expr, "(") {
		return expr
	}
	var out strings.Builder
	done := 0
	for _, m := range callMatches(callRe, expr) {
		start, name, open := m[2], expr[m[2]:m[3]], m[1]-1
		if start < done || !match(name) {
			continue
		}
		end := source.MatchClose(expr, open, f.Language)
		if end < 0 {
			continue
		}
		for _, receiver := range []string{"this.", "self."} {
			if strings.HasSuffix(expr[:start], receiver) {
				start -= len(receiver)
			}
		}
		out.WriteString(expr[done:start])
		out.WriteString(literal)
		done = end + 1
	}
	out.WriteString(expr[done:])
	return out.String()
}

// isBuilder reports whether every return of the function is a URL whose host its parameters
// do not decide. Anything it cannot read, such as an inline `if (x) return y`, is a no.
func (b *urlBuilders) isBuilder(name string) bool {
	if v, ok := b.fixed[name]; ok {
		return v
	}
	fn, ok := b.funcs[name]
	if !ok {
		return false
	}
	t := source.Tool{Params: fn.Params, Class: fn.Class, BodyFrom: fn.BodyFrom, BodyTo: fn.BodyTo, BodyStart: fn.BodyStart, BodyEnd: fn.BodyEnd}
	vars := map[string]bool{} // variables holding such a URL
	for _, p := range fn.Params {
		vars[p] = false
	}
	returns, only := 0, true
	walkTaintWith(b.f, t, nil, ssrfPropagates, func(st source.Stmt, taint *taintSet) {
		isFixed := func(expr string) bool {
			branches := ternaryBranches(expr)
			if branches == nil {
				branches = []string{expr}
			}
			for _, e := range branches {
				e = strings.TrimSpace(e)
				if e == `""` || e == `''` || e == "``" || !vars[e] && !hasFixedHost(e, taint) {
					return false
				}
			}
			return true
		}
		if m := returnRe.FindStringSubmatch(st.Text); m != nil {
			returns++
			only = only && isFixed(m[1])
			return
		}
		if source.ContainsIdent(st.Text, "return") {
			only = false
		}
		a, ok := parseAssign(st.Text)
		if !ok || len(a.ids) != 1 {
			return
		}
		id, rhs := a.ids[0], strings.TrimSuffix(strings.TrimSpace(a.rhs), ";")
		if !a.overwrite {
			vars[id] = vars[id] && appendsPathRe.MatchString(rhs)
			return
		}
		previous, seen := vars[id]
		vars[id] = isFixed(rhs) && (previous || !seen) // a branch may not run
	})
	b.fixed[name] = returns > 0 && only
	return b.fixed[name]
}

// ternaryBranches returns the two values of `cond ? a : b`, or nil when expr is not one.
func ternaryBranches(expr string) []string {
	var quote byte
	depth, nested, question := 0, 0, -1
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case quote != 0:
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case depth != 0:
		case c == '?':
			if i+1 < len(expr) && (expr[i+1] == '.' || expr[i+1] == '?') {
				i++ // a?.b and a ?? b
				continue
			}
			if question < 0 {
				question = i
			} else {
				nested++
			}
		case c == ':' && question >= 0:
			if nested == 0 {
				return []string{strings.TrimSpace(expr[question+1 : i]), strings.TrimSpace(expr[i+1:])}
			}
			nested--
		}
	}
	return nil
}
