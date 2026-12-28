package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A check (an allowlist, a containment test) protects the value it looks at, together with
// what that value was derived from and what is derived from it: not every other parameter of
// the handler. A check that names none of the model's values, such as a loop over the allowed
// roots, cannot be attributed and still protects the whole handler.

type valueGuard struct {
	re *regexp.Regexp
	// roots maps each value to the parameters, or fields of one, it comes from.
	roots map[string]map[string]bool
	// checked are the roots, or their properties, named by the checks passed so far.
	checked map[string]bool
	params  map[string]bool
}

// fieldOfRe matches reading a field of a variable: args.url, args["url"], args.get("url").
var fieldOfRe = regexp.MustCompile(`^(?:await\s+)?([A-Za-z_$][\w$]*)\s*(?:\?\.|\.|\[)[\w$."'\[\]?]*(?:\([^()]*\))?\s*(?:(?:\|\||\?\?|or\b)\s*[\w"'\[\]{}]*)?\s*;?$`)

// callerMatches is re.MatchString for the code of a caller, remembered per file: every
// helper of a large dispatcher is checked against the same, long, body.
func callerMatches(f *source.File, re *regexp.Regexp, code string) bool {
	type key struct{ pattern, code string }
	seen, ok := f.Cache["callerMatches"].(map[key]bool)
	if !ok {
		if f.Cache == nil {
			f.Cache = map[string]any{}
		}
		seen = map[key]bool{}
		f.Cache["callerMatches"] = seen
	}
	k := key{re.String(), code}
	match, ok := seen[k]
	if !ok {
		match = re.MatchString(code)
		seen[k] = match
	}
	return match
}

// mentions reports whether re matches the code of t or what its callers check, without
// building the two into one string for every helper view as CodeText does.
func mentions(f *source.File, re *regexp.Regexp, t source.Tool) bool {
	for _, code := range t.Guards {
		if callerMatches(f, re, code) {
			return true
		}
	}
	t.Guards = nil
	return re.MatchString(f.CodeText(t))
}

// newValueGuard returns the guard of t, and whether a check protects the handler as a whole.
func newValueGuard(f *source.File, t source.Tool, re *regexp.Regexp) (g valueGuard, all bool) {
	for _, code := range t.Guards { // what the callers of a helper check
		if callerMatches(f, re, code) {
			return g, true
		}
	}
	g = valueGuard{re: re, roots: map[string]map[string]bool{}, checked: map[string]bool{}}
	isParam := map[string]bool{}
	g.params = isParam
	for _, p := range t.Params {
		isParam[p] = true
		g.roots[p] = map[string]bool{p: true}
	}
	stmts := f.ToolStatements(t)
	for _, st := range stmts {
		a, ok := parseAssign(st.Text)
		if !ok {
			continue
		}
		rhs := strings.TrimSpace(a.rhs)
		m := fieldOfRe.FindStringSubmatch(rhs)
		// const { url, path } = args, and url = args["url"]: independent values.
		separate := (m != nil && isParam[m[1]]) || (isParam[strings.TrimSuffix(rhs, ";")] && len(a.ids) > 1)
		from := map[string]bool{}
		for id, roots := range g.roots {
			if source.ContainsIdent(rhs, id) {
				for r := range roots {
					from[r] = true
				}
			}
		}
		if len(from) == 0 {
			continue
		}
		for _, id := range a.ids {
			if separate {
				g.roots[id] = map[string]bool{id: true}
				continue
			}
			if g.roots[id] == nil {
				g.roots[id] = map[string]bool{}
			}
			for r := range from {
				g.roots[id][r] = true
			}
		}
	}
	for i, st := range stmts {
		if i == 0 && f.Language == source.Python && len(st.Text) > 0 && (st.Text[0] == '"' || st.Text[0] == '\'') {
			continue // docstring
		}
		if re.MatchString(st.Text) && len(g.mentioned(st.Text)) == 0 {
			return g, true
		}
	}
	return g, false
}

// mentioned returns the roots of the values that text names.
func (g valueGuard) mentioned(text string) map[string]bool {
	out := map[string]bool{}
	for id, roots := range g.roots {
		if source.ContainsIdent(text, id) {
			for r := range roots {
				out[r] = true
			}
		}
	}
	return out
}

// apply clears, at a checking statement, every value related to the ones it names.
func (g valueGuard) apply(stmt string, taint *taintSet) {
	if !g.re.MatchString(stmt) {
		return
	}
	now := g.mentioned(stmt)
	for r := range now {
		// A check that only reads properties of a parameter says nothing about the others.
		if paths := propertyPaths(stmt, r); paths != nil && g.params[r] {
			taint.check(stmt, r)
			for _, p := range paths {
				g.checked[p] = true
			}
			delete(now, r)
			continue
		}
		g.checked[r] = true
	}
	for id, roots := range g.roots {
		for r := range roots {
			if now[r] {
				taint.remove(id)
				break
			}
		}
	}
}

// covers reports whether stmt uses a value that was checked: target.write_text(data) after
// a check on target is contained, although data itself was never looked at.
func (g valueGuard) covers(stmt string) bool {
	for r := range g.mentioned(stmt) {
		if g.checked[r] {
			return true
		}
		for _, p := range propertyPaths(stmt, r) {
			if g.checked[p] {
				return true
			}
		}
	}
	return false
}
