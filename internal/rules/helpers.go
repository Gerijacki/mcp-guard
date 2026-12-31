package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Helper summaries: a tool often passes its parameters to a function that does the dangerous
// thing (`def read_file(path): return _read(path)`). The taint-based rules therefore analyze,
// besides each tool, one synthetic "view" per (helper, tainted parameters) reached from a tool
// with the helper's parameters tainted, and report at the real sink.
//
// Helpers defined in the same file are resolved by taintBodies. Helpers defined in another
// file go through a Resolver and are returned as CrossCalls, which the scanner runs once every
// file has been analyzed (see CheckCross), so the result does not depend on scheduling.

const maxHelperDepth = 3

// MemberSeparator joins the two halves of receiver.name in the name given to a Resolver, when
// the receiver's class is unknown and it may be an imported module.
const MemberSeparator = "::"

var (
	callRe = regexp.MustCompile(`(?:^|[^\w$.])(?:(?:self|cls|this)\.)?([A-Za-z_$][\w$]*)\s*\(`)
	// Method calls on an object: repo.read(, this.repo.read(, self.read(
	methodCallRe = regexp.MustCompile(`(?:^|[^\w$.])((?:self|this)\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)\.(#?[A-Za-z_$][\w$]*)\s*\(`)
	goCallRe     = regexp.MustCompile(`(?:^|[^\w$])(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(`)
	// A statement that mentions a value together with one of these has probably validated it,
	// so the value is not followed into helpers (precision over recall).
	validationRe = regexp.MustCompile(`(?i)\bnot\s+in\b|(?-i:\bin\s+[A-Z][A-Z0-9_]{2,}\b)|\b(?:if|elif|assert)\b[^\n]*?\bin\s+[A-Za-z_]\w{2,}|\.includes\(|\.startswith\(|\.startsWith\(|\bstrings\.HasPrefix|\bre\.(?:match|fullmatch|search)\(|\.test\(|\.MatchString\(|isalnum\(|isalpha\(|isdigit\(|isidentifier\(|\bisinstance\(|allow|\w*(?:valid|sanitiz)\w*\s*\(|\bsafe\w*\s*\(|resolve\(|is_relative_to`)
)

// Resolver finds the single definition of a function that is not defined in the calling file.
// from is the file making the call.
type Resolver func(from *source.File, name string) (*source.File, source.Func, bool)

// ToolChecker is implemented by the rules that can be run on an explicit list of tools
// (the helper views) instead of the tools extracted from the file.
type ToolChecker interface {
	Rule
	CheckTools(f *source.File, tools []source.Tool) []finding.Finding
}

// CrossCall is a call from a tool (or helper view) to a helper defined in another file.
type CrossCall struct {
	Caller      string // display name: the tool, or "tool (via helper)"
	Kind        string
	Line        int
	Annotations map[string]string
	Guards      []string
	OpenArgv    map[string]string
	Calls       []source.HelperCall
	Origin      *source.File // file that defines the helper
	Fn          source.Func
	Params      []string // helper parameters that receive tainted values
	LiteralArgv []string // those that receive a list around a literal program
	FixedHost   []string // those that receive a URL with a host written by the caller
	Helper      string   // non-empty when the caller is itself a helper view
	Depth       int
}

func (c CrossCall) key() string {
	return c.Origin.Path + "|" + c.Fn.Name + "@" + strconv.Itoa(c.Fn.BodyFrom) + "|" + strings.Join(c.Params, ",") + "|" + strings.Join(c.LiteralArgv, ",") + "|" + strings.Join(c.FixedHost, ",") + "|" + fmt.Sprint(c.OpenArgv) + "|" + checksOnTheWay(c.Calls) // fmt prints a map in key order
}

// view turns the call into a synthetic tool whose body is the helper's.
func (c CrossCall) view() source.Tool {
	name := c.Caller + " (via " + c.Fn.Name + ")"
	if c.Helper != "" {
		name = c.Caller + " → " + c.Fn.Name
	}
	return source.Tool{
		Name: name, Kind: c.Kind, Line: c.Line, Annotations: c.Annotations,
		Params: c.Params, LiteralArgv: c.LiteralArgv, FixedHost: c.FixedHost, OpenArgv: c.OpenArgv, Helper: c.Fn.Name, Guards: c.Guards, Calls: c.Calls, Class: c.Fn.Class,
		BodyFrom: c.Fn.BodyFrom, BodyTo: c.Fn.BodyTo, BodyStart: c.Fn.BodyStart, BodyEnd: c.Fn.BodyEnd,
	}
}

type helperState struct {
	file    *source.File
	funcs   map[string]source.Func // same-file helpers (unambiguous names)
	resolve Resolver
	seen    map[string]int // helper views created in this file, at the smallest depth reached
	cross   []CrossCall
}

// localFuncs returns the functions of f that are not MCP handlers and whose name is unique.
func localFuncs(f *source.File) map[string]source.Func {
	handlers := map[[2]int]bool{}
	for _, t := range append(append([]source.Tool(nil), f.Tools...), f.Handlers...) {
		handlers[[2]int{t.BodyFrom, t.BodyTo}] = true
	}
	funcs := map[string]source.Func{}
	ambiguous := map[string]bool{}
	for _, fn := range f.Funcs {
		if handlers[[2]int{fn.BodyFrom, fn.BodyTo}] {
			continue
		}
		for _, name := range FuncNames(fn) {
			if _, dup := funcs[name]; dup && funcs[name].BodyFrom != fn.BodyFrom {
				ambiguous[name] = true
			}
			funcs[name] = fn
		}
	}
	for name := range ambiguous {
		delete(funcs, name) // two functions with one name: do not guess which one is called
	}
	for name, fn := range funcs {
		if name == fn.Name && fn.Class != "" && ImportsName(f, name) {
			delete(funcs, name) // a bare call to an imported name is not this method
		}
	}
	return funcs
}

// FuncNames are the names a function is called by: its own, unless it is only reachable
// through its class (Owner), and Class.name for methods.
func FuncNames(fn source.Func) []string {
	var names []string
	if fn.Owner == "" {
		names = append(names, fn.Name)
	}
	if fn.Class != "" {
		names = append(names, fn.Class+"."+fn.Name)
	}
	return names
}

// callMatches is FindAllStringSubmatchIndex for the call patterns, which consume the character
// before a name: the "(" of one call must still be there for a call nested directly in it.
func callMatches(re *regexp.Regexp, s string) [][]int {
	var out [][]int
	for from := 0; from < len(s); {
		m := re.FindStringSubmatchIndex(s[from:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += from
			}
		}
		out = append(out, m)
		from = m[1] - 1 // the "("
	}
	return out
}

// methodCalls finds the calls on objects whose class is known, as (name, offset of "(") with
// name in the Class.method form. current is the class of the code being walked, if any.
func methodCalls(f *source.File, stmt, current string) (names []string, parens []int) {
	for _, m := range callMatches(methodCallRe, stmt) {
		receiver, method := stmt[m[2]:m[3]], stmt[m[4]:m[5]]
		class := f.Types[receiver]
		switch {
		case receiver == "this" || receiver == "self":
			class = current
		case class == "" && receiver[0] >= 'A' && receiver[0] <= 'Z' && !strings.Contains(receiver, "."):
			class = receiver // a static method
		}
		switch {
		case class != "":
			names, parens = append(names, class+"."+method), append(parens, m[1]-1)
		case !strings.Contains(receiver, ".") && receiver != "this" && receiver != "self":
			names, parens = append(names, receiver+MemberSeparator+method), append(parens, m[1]-1)
		}
	}
	return names, parens
}

// const run = logging.wrapHandler(dispatch), const safe = withRetry(dispatch)
var wrapperAliasRe = regexp.MustCompile(`\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:[A-Za-z_$][\w$]*\.)*(?:wrap|with[A-Z_])\w*\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]`)

// wrapperAliases maps the name of a wrapped function to the function: calling one runs the other.
func wrapperAliases(f *source.File) map[string]string {
	if m, ok := f.Cache["wrapperAliases"].(map[string]string); ok {
		return m
	}
	m := map[string]string{}
	if f.Language == source.TypeScript {
		for _, a := range wrapperAliasRe.FindAllStringSubmatch(f.Skeleton(), -1) {
			m[a[1]] = a[2]
		}
	}
	if f.Cache == nil {
		f.Cache = map[string]any{}
	}
	f.Cache["wrapperAliases"] = m
	return m
}

// taintBodies is toolBodies plus the same-file helper views. Calls into other files are only
// found when a Resolver is set with SetResolver (see PendingCalls).
func taintBodies(f *source.File) []source.Tool {
	if v, ok := f.Cache["taintBodies"]; ok {
		return v.([]source.Tool)
	}
	out, _ := buildViews(f, nil)
	return out
}

// buildViews computes (and caches) the tools plus helper views of f, and the calls that leave f.
func buildViews(f *source.File, resolve Resolver) ([]source.Tool, []CrossCall) {
	base := append(toolBodies(f), f.Handlers...)
	out := base
	var cross []CrossCall
	if len(base) > 0 && (len(f.Funcs) > 0 || resolve != nil) {
		st := &helperState{file: f, funcs: localFuncs(f), resolve: resolve, seen: map[string]int{}}
		if len(st.funcs) > 0 || resolve != nil {
			out = append([]source.Tool(nil), base...)
			for _, t := range base {
				out = append(out, st.views(t, 0)...)
			}
		}
		cross = st.cross
		if f.Cache == nil {
			f.Cache = map[string]any{}
		}
		f.Cache["localViewKeys"] = st.seen
	}
	if f.Cache == nil {
		f.Cache = map[string]any{}
	}
	f.Cache["taintBodies"] = out
	f.Cache["crossCalls"] = cross
	return out, cross
}

// PendingCalls returns the calls from f's tools into helpers defined in other files, found
// with resolve. It also (re)builds f's own helper views.
func PendingCalls(f *source.File, resolve Resolver) []CrossCall {
	if resolve == nil {
		return nil
	}
	_, cross := buildViews(f, resolve)
	return cross
}

// CheckCross runs the taint rules on helper views of g that were reached from other files,
// and returns the findings plus the calls those helpers make into yet other files.
// done holds the (file, helper, params) keys already analyzed anywhere, with the smallest depth
// each was reached at; it is updated.
func CheckCross(rs []Rule, g *source.File, calls []CrossCall, resolve Resolver, done map[string]int) ([]finding.Finding, []CrossCall) {
	var views []source.Tool
	var next []CrossCall
	st := &helperState{file: g, funcs: localFuncs(g), resolve: resolve, seen: map[string]int{}}
	if keys, ok := g.Cache["localViewKeys"].(map[string]int); ok {
		for k, depth := range keys { // helpers already analyzed through g's own tools
			reach(done, k, depth)
			st.seen[k] = done[k]
		}
	}
	for _, c := range calls {
		analyzed, covered := reach(done, c.key(), c.Depth)
		if covered {
			continue
		}
		v := c.view()
		if !analyzed {
			views = append(views, v)
		}
		if c.Depth+1 < maxHelperDepth {
			views = append(views, st.views(v, c.Depth+1)...)
		}
	}
	next = st.cross
	var out []finding.Finding
	for _, r := range rs {
		if tc, ok := r.(ToolChecker); ok && len(views) > 0 {
			out = append(out, tc.CheckTools(g, views)...)
		}
	}
	return out, next
}

// SortCalls orders calls deterministically (by caller, then helper).
func SortCalls(cs []CrossCall) {
	sort.SliceStable(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.Caller != b.Caller {
			return a.Caller < b.Caller
		}
		if ak, bk := a.key(), b.key(); ak != bk {
			return ak < bk
		}
		return a.Depth < b.Depth
	})
}

// reach records that the view under key was reached at depth. analyzed reports that it was
// reached before, so it must not be analyzed twice; covered, that this was by a chain at
// least as short, so there is nothing further to follow either. A shorter chain leaves room
// under maxHelperDepth for calls the longer one could not follow.
func reach(seen map[string]int, key string, depth int) (analyzed, covered bool) {
	old, analyzed := seen[key]
	if analyzed && old <= depth {
		return true, true
	}
	seen[key] = depth
	return analyzed, false
}

func (h *helperState) views(t source.Tool, depth int) []source.Tool {
	if depth >= maxHelperDepth {
		return nil
	}
	f := h.file
	re := callRe
	if f.Language == source.Go {
		re = goCallRe
	}
	var views []source.Tool
	literal := map[string]bool{} // lists around a literal program
	for _, p := range t.LiteralArgv {
		literal[p] = true
	}
	fixed := map[string]bool{} // URLs whose host the server wrote
	for _, p := range t.FixedHost {
		fixed[p] = true
	}
	// A link returned by an API is not the model's value, so it is not followed into helpers.
	follow := func(_, rhs string, taint *taintSet) bool {
		return !isPaginationLink(strings.TrimPrefix(strings.TrimSpace(rhs), "await "), t) &&
			!h.buildsValidated(rhs, taint) &&
			!configuredDestination(strings.TrimSpace(rhs), taint)
	}
	own := "" // the caller's code, built once: it guards every helper it calls
	builders := urlBuildersOf(f)
	var stmts []string // the caller's statements, built once like own
	lists := newArgLists(t)
	before := -1                 // statements walked before the current one
	checked, read := "", 0       // those of stmts[:read] that check or sanitize something
	derived := map[string]bool{} // values that come out of them
	walkTaintWith(f, t, nil, follow, func(st source.Stmt, taint *taintSet) {
		before++
		if id := literalArgv(st.Text, f.Language); id != "" {
			literal[id] = true
		}
		if a, ok := parseAssign(st.Text); ok && len(a.ids) == 1 {
			fixed[a.ids[0]] = hasFixedHost(builders.mask(a.rhs), taint)
		}
		unread := st.Text // the statement without the names of the helpers that can be read
		lists.record(st.Text, f.Language)
		var names []string
		var parens []int
		for _, m := range callMatches(re, st.Text) {
			names, parens = append(names, st.Text[m[2]:m[3]]), append(parens, m[1]-1)
		}
		if f.Language != source.Go { // goCallRe already matches any receiver
			n, p := methodCalls(f, st.Text, t.Class)
			names, parens = append(names, n...), append(parens, p...)
		}
		froms := make([]*source.File, len(names)) // where each name is resolved from
		for i := range froms {
			froms[i] = f
		}
		n, p, from := h.factoryCalls(st.Text, t.Class)
		names, parens, froms = append(names, n...), append(parens, p...), append(froms, from...)
		for i, name := range names {
			written := name
			if target, ok := wrapperAliases(f)[name]; ok {
				name = target
			}
			origin, fn, ok := h.lookup(froms[i], name)
			if !ok {
				continue
			}
			local := origin == nil
			args := callArgs(st.Text, parens[i], f.Language)
			// validate_branch may be the function that runs git: the name of a function that
			// does something itself proves nothing. One that only checks keeps its word.
			call := st.Text
			if h.operates(froms[i], fn, origin, maxHelperDepth) {
				call, unread = withoutCall(call, written), withoutCall(unread, written)
			}
			validated := validationRe.MatchString(call)
			tainted := taintedParams(f, fn, args, taint, validated)
			if len(tainted) == 0 {
				continue
			}
			argv := paramsWhere(fn, args, func(a string) bool { return literal[a] || hasLiteralHead(a, f.Language) })
			open := lists.open(fn, args, taint, f.Language)
			hosts := paramsWhere(fn, args, func(a string) bool { return fixed[a] || hasFixedHost(builders.mask(a), taint) })
			if own == "" {
				own = f.CodeText(source.Tool{BodyFrom: t.BodyFrom, BodyTo: t.BodyTo})
			}
			guards := append(append([]string(nil), t.Guards...), own)
			if stmts == nil {
				for _, s := range f.ToolStatements(source.Tool{BodyFrom: t.BodyFrom, BodyTo: t.BodyTo}) {
					stmts = append(stmts, s.Text)
				}
			}
			for ; read < min(before, len(stmts)); read++ {
				checking := checkingRe.MatchString(stmts[read])
				if checking {
					checked += stmts[read] + "\n"
				}
				traceChecked(stmts[read], checking, derived)
			}
			calls := append(append([]source.HelperCall(nil), t.Calls...),
				newHelperCall(stmts, min(before, len(stmts)), checked, derived, t.Params, argExpressions(f, fn, args)))
			if local {
				c := CrossCall{Caller: t.Name, Kind: t.Kind, Line: t.Line, Annotations: t.Annotations, Guards: guards, Calls: calls, Origin: f, Fn: fn, Params: tainted, LiteralArgv: argv, FixedHost: hosts, OpenArgv: open, Helper: t.Helper, Depth: depth}
				analyzed, covered := reach(h.seen, c.key(), depth)
				if covered {
					continue
				}
				view := c.view()
				if !analyzed {
					views = append(views, view)
				}
				views = append(views, h.views(view, depth+1)...)
				continue
			}
			h.cross = append(h.cross, CrossCall{Caller: t.Name, Kind: t.Kind, Line: t.Line, Annotations: t.Annotations, Guards: guards, Calls: calls, Origin: origin, Fn: fn, Params: tainted, LiteralArgv: argv, FixedHost: hosts, OpenArgv: open, Helper: t.Helper, Depth: depth + 1})
		}
		if validationRe.MatchString(unread) { // values checked here are not followed any further
			for _, id := range append([]string(nil), taint.order...) {
				if taint.has[id] && source.ContainsIdent(st.Text, id) {
					taint.check(st.Text, id)
				}
			}
		}
	})
	return views
}

// operationRe matches code that does something with its input rather than only looking at it:
// runs a program, touches files, sends a request or a query.
var operationRe = regexp.MustCompile(`\b(?:execSync|execFileSync|execFile|spawn|spawnSync|readFileSync|writeFileSync|readFile|writeFile|unlinkSync|unlink|rmSync|urlopen|fetch)\s*\(|(?:^|[^.\w])exec\s*\(|\bchild_process\b|\bsubprocess\.|\bos\.(?:system|popen|remove|unlink|ReadFile|WriteFile|Open|Create|Remove|RemoveAll)\b|\bexec\.Command|\bopen\s*\(|\b(?:requests|httpx|axios|shutil)\.|\.(?:execute|query)\s*\(`)

// funcCode is the code of fn without comments. f may be a file other than the one being
// checked, and checked at the same time: its content is read, never its caches.
func funcCode(f *source.File, fn source.Func) string {
	from, to := max(0, fn.BodyFrom), min(len(f.Content), fn.BodyTo)
	if from >= to {
		return ""
	}
	return source.MaskComments(f.Content[from:to], f.Language)
}

// validatedRe matches handing a value to a function that validates it: validateMode(mode).
var validatedRe = regexp.MustCompile(`(?i)\w*(?:valid|assert)\w*\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]`)

// wholeCallRe matches an expression that is one call: statePath(mode).
var wholeCallRe = regexp.MustCompile(`^(?:await\s+)?(?:(?:self|cls|this)\.)?([A-Za-z_$][\w$]*)(\()[\s\S]*\)$`)

// buildsValidated reports whether rhs calls a function that does nothing but build a value,
// and validates every model-controlled argument on the way: what it returns is clean.
func (h *helperState) buildsValidated(rhs string, taint *taintSet) bool {
	rhs = strings.TrimSpace(rhs)
	m := wholeCallRe.FindStringSubmatchIndex(rhs)
	if m == nil {
		return false
	}
	origin, fn, ok := h.lookup(h.file, rhs[m[2]:m[3]])
	if !ok || h.operates(h.file, fn, origin, maxHelperDepth) {
		return false
	}
	tainted := taintedParams(h.file, fn, callArgs(rhs, m[4], h.file.Language), taint, false)
	if origin == nil {
		origin = h.file
	}
	checked := map[string]bool{}
	for _, v := range validatedRe.FindAllStringSubmatch(funcCode(origin, fn), -1) {
		checked[v[1]] = true
	}
	for _, p := range tainted {
		if !checked[p] {
			return false
		}
	}
	return len(tainted) > 0
}

// operates reports whether fn, or a function it calls, does something with what it is given.
func (h *helperState) operates(f *source.File, fn source.Func, origin *source.File, depth int) bool {
	if origin != nil {
		f = origin
	}
	body := funcCode(f, fn)
	if operationRe.MatchString(body) {
		return true
	}
	if depth <= 0 {
		return false
	}
	re := callRe
	if f.Language == source.Go {
		re = goCallRe
	}
	for _, m := range callMatches(re, body) {
		if from, callee, ok := h.lookup(f, body[m[2]:m[3]]); ok && callee.BodyFrom != fn.BodyFrom {
			if h.operates(f, callee, from, depth-1) {
				return true
			}
		}
	}
	return false
}

// withoutCall blanks the name of every call to name in stmt.
func withoutCall(stmt, name string) string {
	return strings.ReplaceAll(stmt, name+"(", "_(")
}

// taintedParams maps the call arguments to fn's parameters and returns those that receive a
// tainted value.
func taintedParams(f *source.File, fn source.Func, args []string, taint *taintSet, validated bool) []string {
	var tainted []string
	if f.Language == source.TypeScript && len(args) == 1 && strings.HasPrefix(args[0], "{") && !validated {
		return taintedProps(fn, args[0], taint)
	}
	for i, a := range args {
		param := ""
		if name, val, isKw := strings.Cut(a, "="); isKw && f.Language == source.Python && isPlainIdent(strings.TrimSpace(name)) {
			param, a = strings.TrimSpace(name), val
		} else if i < len(fn.Params) {
			param = fn.Params[i]
		}
		if param == "" || !contains(fn.Params, param) || taint.find(a) == "" || validated {
			continue
		}
		tainted = append(tainted, param)
	}
	return tainted
}

// argExpressions maps each parameter of fn to the argument of the call that reaches it.
func argExpressions(f *source.File, fn source.Func, args []string) map[string]string {
	out := map[string]string{}
	if f.Language == source.TypeScript && len(args) == 1 && strings.HasPrefix(args[0], "{") {
		// An object argument: any destructured parameter comes from somewhere inside it.
		for _, p := range fn.Params {
			out[p] = args[0]
		}
		if close := source.MatchClose(args[0], 0, source.TypeScript); close > 0 {
			for _, seg := range source.SplitArgs(args[0], 1, close, source.TypeScript) {
				name, value, ok := strings.Cut(seg.Text(args[0]), ":")
				if !ok {
					value = name // shorthand
				}
				if name = strings.TrimSpace(name); contains(fn.Params, name) {
					out[name] = value
				}
			}
		}
		return out
	}
	for i, a := range args {
		if name, val, isKw := strings.Cut(a, "="); isKw && f.Language == source.Python && isPlainIdent(strings.TrimSpace(name)) {
			out[strings.TrimSpace(name)] = val
		} else if i < len(fn.Params) {
			out[fn.Params[i]] = a
		}
	}
	return out
}

// paramsWhere returns the parameters of fn whose argument in the call satisfies match.
func paramsWhere(fn source.Func, args []string, match func(arg string) bool) []string {
	var out []string
	for i, a := range args {
		if i < len(fn.Params) && match(strings.TrimSpace(a)) {
			out = append(out, fn.Params[i])
		}
	}
	return out
}

// hasFixedHost reports whether expr builds a URL whose destination no tainted value decides.
func hasFixedHost(expr string, taint *taintSet) bool {
	expr = strings.TrimSpace(expr)
	return urlBuildRe.MatchString(expr) && urlHostTainted(expr, taint) == ""
}

// taintedProps matches an object argument, f({ url: x, path }), with the destructured
// parameters of the same names. A tainted spread reaches all of them.
func taintedProps(fn source.Func, obj string, taint *taintSet) []string {
	close := source.MatchClose(obj, 0, source.TypeScript)
	if close < 0 {
		return nil
	}
	var tainted []string
	for _, seg := range source.SplitArgs(obj, 1, close, source.TypeScript) {
		prop := seg.Text(obj)
		if rest, spread := strings.CutPrefix(prop, "..."); spread {
			if taint.find(rest) != "" {
				return fn.Params
			}
			continue
		}
		name, value, ok := strings.Cut(prop, ":")
		if !ok {
			value = name // shorthand
		}
		if name = strings.TrimSpace(name); contains(fn.Params, name) && taint.find(value) != "" {
			tainted = append(tainted, name)
		}
	}
	// The object goes to a parameter that is not destructured.
	if tainted == nil && len(fn.Params) == 1 && taint.find(obj) != "" {
		return fn.Params
	}
	return tainted
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func isPlainIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

var (
	_ ToolChecker = fileAccessRule{}
	_ ToolChecker = commandInjectionRule{}
	_ ToolChecker = sqlInjectionRule{}
	_ ToolChecker = ssrfRule{}
	_ ToolChecker = deserializationRule{}
	_ ToolChecker = argInjectionRule{}
)
