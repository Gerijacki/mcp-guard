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
	re   *regexp.Regexp
	lang source.Language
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
// The parameters of a helper that its callers checked are added to t.FixedParams.
func newValueGuard(f *source.File, t *source.Tool, re *regexp.Regexp) (g valueGuard, all bool) {
	passed, all := checkedByCallers(f, *t, re)
	if all {
		return g, true
	}
	if len(passed) > 0 {
		t.FixedParams = append(append([]string(nil), t.FixedParams...), passed...)
	}
	stmts := f.ToolStatements(*t)
	texts := make([]string, len(stmts))
	for i, st := range stmts {
		texts[i] = st.Text
	}
	g = followValues(re, t.Params, texts)
	g.lang = f.Language
	for _, st := range stmts {
		if g.matches(st.Text) && len(g.mentioned(st.Text)) == 0 {
			return g, true
		}
	}
	return g, false
}

// matches reports whether stmt is a check. The wording of a message is not: "ask an admin to
// add it to ALLOWED_DIRS" restricts nothing.
func (g valueGuard) matches(stmt string) bool {
	return g.re.MatchString(stmt) && g.re.MatchString(source.MaskProse(stmt, g.lang))
}

// followValues records which parameters, or fields of one, each value of a body comes from.
func followValues(re *regexp.Regexp, params, stmts []string) valueGuard {
	g := valueGuard{re: re, roots: map[string]map[string]bool{}, checked: map[string]bool{}, params: map[string]bool{}}
	for _, p := range params {
		g.params[p] = true
		g.roots[p] = map[string]bool{p: true}
	}
	for _, st := range stmts {
		a, ok := parseAssign(st)
		if !ok {
			continue
		}
		rhs := strings.TrimSpace(a.rhs)
		m := fieldOfRe.FindStringSubmatch(rhs)
		// const { url, path } = args, and url = args["url"]: independent values.
		separate := (m != nil && g.params[m[1]]) || (g.params[strings.TrimSuffix(rhs, ";")] && len(a.ids) > 1)
		from := g.sources(rhs)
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
	return g
}

// sources is mentioned, down to the fields of a parameter: Path(args["repo"]) comes from
// args["repo"] and not from whatever else args holds.
func (g valueGuard) sources(text string) map[string]bool {
	out := map[string]bool{}
	for id, roots := range g.roots {
		if !source.ContainsIdent(text, id) {
			continue
		}
		if g.params[id] {
			if fields := fieldReads(text, id); fields != nil {
				for _, field := range fields {
					out[field] = true
				}
				continue
			}
		}
		for r := range roots {
			out[r] = true
		}
	}
	return out
}

// fieldReads names the fields of id that text reads, as id["name"] however they are written
// (id.name, id["name"], id.get("name")), or nil when it also uses id in another way.
func fieldReads(text, id string) []string {
	quoted := regexp.QuoteMeta(id)
	get := regexp.MustCompile(`(^|[^\w$.])(` + quoted + `)\.get\(\s*(["'][\w-]+["'])[^()]*\)`)
	text = get.ReplaceAllString(text, "${1}${2}[${3}]")
	var out []string
	for _, path := range propertyPaths(text, id) {
		name := strings.Trim(strings.TrimLeft(path[len(id):], "?.[ "), "] \"'")
		out = append(out, id+`["`+name+`"]`)
	}
	return out
}

// checkedByCallers returns the parameters of a helper view that receive a value its callers
// checked. A check that names none of the model's values protects them all.
func checkedByCallers(f *source.File, t source.Tool, re *regexp.Regexp) (passed []string, all bool) {
	checked := map[string]bool{} // parameters of the current level that are already safe
	for i, call := range t.Calls {
		matches := i < len(t.Guards) && callerMatches(f, re, t.Guards[i]) &&
			callerMatches(f, re, source.MaskProse(t.Guards[i], f.Language))
		if !matches && len(checked) == 0 {
			continue
		}
		g := followValues(re, call.Params, call.Stmts)
		g.lang = f.Language
		safe := map[string]bool{}
		for p := range checked {
			safe[p] = true
		}
		if matches {
			for _, st := range call.Stmts {
				if !g.matches(st) {
					continue
				}
				named := g.sources(st)
				if len(named) == 0 {
					return nil, true
				}
				for r := range named {
					safe[r] = true
				}
			}
		}
		next := map[string]bool{}
		for param, arg := range call.Args {
			for r := range g.sources(arg) {
				for s := range safe {
					if r == s || strings.HasPrefix(r, s+"[") || strings.HasPrefix(s, r+"[") {
						next[param] = true
					}
				}
			}
		}
		checked = next
	}
	all = len(t.Calls) > 0
	for _, p := range t.Params {
		if checked[p] {
			passed = append(passed, p)
		} else {
			all = false
		}
	}
	return passed, all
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
	if !g.matches(stmt) {
		return
	}
	now := g.mentioned(stmt)
	for r := range now {
		// A check that only reads properties of a parameter says nothing about the others.
		if paths := propertyPaths(stmt, r); paths != nil && g.params[r] {
			taint.check(stmt, r)
			for _, p := range fieldReads(stmt, r) {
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
		for _, p := range fieldReads(stmt, r) {
			if g.checked[p] {
				return true
			}
		}
	}
	return false
}
