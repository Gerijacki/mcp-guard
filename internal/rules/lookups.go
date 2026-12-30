package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Table lookups: `config = servers[name]` picks one of the entries somebody else wrote. The
// model chooses which, not what is in it, unless the table itself is its input.

// lookedUp stands for the result of a lookup.
const lookedUp = `"looked-up"`

var lookupRe = regexp.MustCompile(`^(?:await\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\](?:\s*(?:\|\||\?\?|or\s)\s*(?:null|undefined|None|\{\}))?\s*;?$`)

var returnsNothingRe = regexp.MustCompile(`\breturn(?:\s+(?:null|undefined|None))?\s*;?\s*\}?$`)

type lookups struct {
	f     *source.File
	funcs map[string]source.Func // same-file functions
	known map[string]bool        // memoized answers, by function name
}

// lookupsOf returns the lookups of f, which are kept on the file: a walk is started for every
// tool and helper view, and reading the file's functions each time is too slow for large ones.
func lookupsOf(f *source.File) *lookups {
	if l, ok := f.Cache["lookups"].(*lookups); ok {
		return l
	}
	l := &lookups{f: f, known: map[string]bool{}}
	if f.Cache == nil {
		f.Cache = map[string]any{}
	}
	f.Cache["lookups"] = l
	return l
}

// mask replaces with a literal what expr gets from a table that is not tainted: expr as a
// whole, or the calls to functions that only return such a lookup.
func (l *lookups) mask(expr string, taint *taintSet) string {
	if m := lookupRe.FindStringSubmatch(strings.TrimSpace(expr)); m != nil && taint.find(m[1]) == "" {
		return lookedUp
	}
	return maskCalls(l.f, expr, lookedUp, l.onlyLooksUp)
}

// onlyLooksUp reports whether every return of the function is an entry of a table that it
// neither receives nor fills, or nothing.
func (l *lookups) onlyLooksUp(name string) bool {
	if v, ok := l.known[name]; ok {
		return v
	}
	if l.funcs == nil {
		l.funcs = localFuncs(l.f)
	}
	fn, ok := l.funcs[name]
	if !ok {
		return false
	}
	t := source.Tool{BodyFrom: fn.BodyFrom, BodyTo: fn.BodyTo, BodyStart: fn.BodyStart, BodyEnd: fn.BodyEnd}
	found, only := false, true
	var tables []string
	for _, st := range l.f.ToolStatements(t) {
		m := returnRe.FindStringSubmatch(st.Text)
		if m == nil {
			// if (!name) return null; gives nothing back either
			only = only && (returnsNothingRe.MatchString(st.Text) || !source.ContainsIdent(st.Text, "return"))
			continue
		}
		value := strings.TrimSuffix(strings.TrimSpace(m[1]), ";")
		if value == "" || value == "null" || value == "undefined" || value == "None" {
			continue
		}
		table := lookupRe.FindStringSubmatch(value)
		if table == nil {
			only = false
			continue
		}
		root, _, _ := strings.Cut(table[1], ".")
		only = only && !slices.Contains(fn.Params, root)
		tables, found = append(tables, table[1]), true
	}
	code := l.f.CodeText(t)
	for _, table := range tables {
		only = only && !regexp.MustCompile(regexp.QuoteMeta(table)+`\s*\[[^\n]*\]\s*=[^=]`).MatchString(code)
	}
	l.known[name] = found && only
	return found && only
}
