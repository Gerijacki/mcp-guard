package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Path confiners: a function such as `memory_path(name)` that rejects whatever would leave the
// allowed directory. Its result is not a model-chosen path, whatever it is given.

// confinedPath stands for the result of a path confiner.
const confinedPath = `"confined"`

var rejectRe = regexp.MustCompile(`\b(?:raise|throw)\b`)

// Replacing everything but letters, digits, "_" and "-" leaves no separator and no "..".
var nameOnlyRe = regexp.MustCompile(`[A-Za-z_$][\w$]*\.replace(?:All)?\(\s*/\[\^(?:[A-Za-z0-9_-]|\\[wd_-])+\]\+?/g[a-z]*\s*,[^()]*\)` +
	`|\bre\.sub\(\s*r?["']\[\^(?:[A-Za-z0-9_-]|\\[wd_-])+\]\+?["']\s*,\s*["'][A-Za-z0-9_-]*["']\s*,\s*[A-Za-z_]\w*\s*\)`)

// rejectsInvalid reports whether the function throws unless a validation call accepts each of
// its parameters. A direct `if not validate(x)` in a handler is trusted the same way.
func rejectsInvalid(fn source.Func, code string) bool {
	if len(fn.Params) == 0 || !rejectRe.MatchString(code) {
		return false
	}
	for _, p := range fn.Params {
		if !regexp.MustCompile(`(?:!|\bnot\s+)\s*(?:\w+\.)?(?:[Vv]alidate|[Ii]s_?[Vv]alid)\w*\s*\(\s*` + regexp.QuoteMeta(p) + `\s*\)`).MatchString(code) {
			return false
		}
	}
	return true
}

// onlyNames reports whether the function uses each of its parameters only through such a
// replacement.
func onlyNames(fn source.Func, code string) bool {
	if len(fn.Params) == 0 || !nameOnlyRe.MatchString(code) {
		return false
	}
	rest := nameOnlyRe.ReplaceAllString(code, confinedPath)
	for _, p := range fn.Params {
		if source.ContainsIdent(rest, p) {
			return false
		}
	}
	return true
}

type pathConfiners struct {
	f       *source.File
	funcs   map[string]source.Func // same-file functions
	guardRe *regexp.Regexp
	known   map[string]bool // memoized answers, by function name
}

func newPathConfiners(f *source.File, guardRe *regexp.Regexp) *pathConfiners {
	c := &pathConfiners{f: f, guardRe: guardRe, known: map[string]bool{}}
	if f.Language != source.Go { // Go reports the rejection as an error value
		c.funcs = localFuncs(f)
	}
	return c
}

// mask replaces the calls to path confiners in expr with a literal.
func (c *pathConfiners) mask(expr string) string {
	return maskCalls(c.f, expr, confinedPath, func(name string) bool { return c.confines(name) })
}

// confines reports whether the function checks containment and rejects what fails the check,
// or only ever returns what such a function returned.
func (c *pathConfiners) confines(name string) bool {
	if v, ok := c.known[name]; ok {
		return v
	}
	fn, ok := c.funcs[name]
	if !ok {
		return false
	}
	c.known[name] = false // a recursive function does not vouch for itself
	t := source.Tool{BodyFrom: fn.BodyFrom, BodyTo: fn.BodyTo, BodyStart: fn.BodyStart, BodyEnd: fn.BodyEnd}
	code := c.f.CodeText(t)
	result := c.guardRe.MatchString(code) && rejectRe.MatchString(code) || onlyNames(fn, code) || rejectsInvalid(fn, code)
	if !result {
		returns, only := 0, true
		for _, st := range c.f.ToolStatements(t) {
			if m := returnRe.FindStringSubmatch(st.Text); m != nil {
				returns++
				value := strings.TrimSpace(m[1])
				only = only && c.mask(value) == confinedPath
			} else if source.ContainsIdent(st.Text, "return") {
				only = false
			}
		}
		result = returns > 0 && only
	}
	c.known[name] = result
	return result
}
