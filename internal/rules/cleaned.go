package rules

import (
	"regexp"
	"sort"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A helper is analyzed with its parameters tainted, without any rule's sanitizers. Those are
// applied when a rule runs: a parameter is clean when what the caller passed to it had been
// sanitized by then.

// cleanedByCallers returns the parameters of a helper view whose argument was sanitized on the
// way. Only a sanitizer cleans here: a value this simpler walk cannot follow stays tainted.
func cleanedByCallers(f *source.File, t source.Tool, sanitizer *regexp.Regexp) []string {
	if sanitizer == nil || len(t.Calls) == 0 {
		return nil
	}
	// Cheap first: most callers sanitize nothing. Each body is matched once per file.
	sanitizes := false
	for _, code := range t.Guards {
		sanitizes = sanitizes || callerMatches(f, sanitizer, code)
	}
	if !sanitizes {
		return nil
	}
	clean := map[string]bool{}
	for _, call := range t.Calls {
		taint := newTaintSet(f.Language, call.Params)
		sanitized := map[string]bool{}
		for p := range clean {
			taint.remove(p)
			sanitized[p] = true
		}
		for _, st := range call.Stmts[:call.Before] {
			a, ok := parseAssign(st)
			if !ok {
				continue
			}
			switch {
			case sanitizer.MatchString(a.rhs):
				for _, id := range a.ids {
					taint.remove(id)
					sanitized[id] = true
				}
			case taint.find(a.rhs) != "":
				for _, id := range a.ids {
					taint.add(id)
					delete(sanitized, id)
				}
			case mentionsAny(a.rhs, sanitized): // built from what was cleaned
				for _, id := range a.ids {
					if !taint.has[id] {
						sanitized[id] = true
					}
				}
			}
		}
		next := map[string]bool{}
		for param, arg := range call.Args {
			if sanitizer.MatchString(arg) || taint.find(arg) == "" && mentionsAny(arg, sanitized) {
				next[param] = true
			}
		}
		clean = next
	}
	var out []string
	for _, p := range t.Params {
		if clean[p] {
			out = append(out, p)
		}
	}
	return out
}

func mentionsAny(text string, ids map[string]bool) bool {
	for id := range ids {
		if source.ContainsIdent(text, id) {
			return true
		}
	}
	return false
}

// checkingRe matches the code that any rule takes as a check or a sanitizer.
var checkingRe = regexp.MustCompile(pathGuardRe.String() + "|" + pathSanitizeRe.String() + "|" + shellQuoteRe.String() + "|" + sqlSanitizerRe.String() + "|" + validationRe.String())

// newHelperCall records one call. checked is the code that ran before it and checks or
// sanitizes something, derived the values assigned from it; Checks keeps the parameters whose
// argument is about either.
func newHelperCall(stmts []string, before int, checked string, derived map[string]bool, params []string, args map[string]string) source.HelperCall {
	var about []string
	for p, arg := range args {
		touched := checkingRe.MatchString(arg)
		for _, id := range source.Identifiers(arg) {
			touched = touched || derived[id] || checked != "" && source.ContainsIdent(checked, id)
		}
		if touched {
			about = append(about, p)
		}
	}
	sort.Strings(about)
	return source.HelperCall{Stmts: stmts, Before: before, Checks: strings.Join(about, ","), Params: params, Args: args}
}

// traceChecked records the values that come out of a check or a sanitizer, or out of such a value.
func traceChecked(stmt string, checking bool, derived map[string]bool) {
	a, ok := parseAssign(stmt)
	if !ok {
		return
	}
	for _, id := range source.Identifiers(a.rhs) {
		checking = checking || derived[id]
	}
	if checking {
		for _, id := range a.ids {
			derived[id] = true
		}
	}
}

// checksOnTheWay says which arguments callers check or sanitize before a call. Two calls of
// one helper that differ in it are analyzed apart: a careful tool must not hide a careless one.
func checksOnTheWay(calls []source.HelperCall) string {
	var b strings.Builder
	for _, call := range calls {
		b.WriteString(call.Checks + ";")
	}
	if strings.Trim(b.String(), ";") == "" {
		return ""
	}
	return b.String()
}
