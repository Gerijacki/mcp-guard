package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

var tsScreamingRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

// tsConstant returns the offset of the value of "const ident = ..." declared at the top level
// of the file. It refuses a name that is also bound inside the file, as a parameter or a
// local variable: the registration may mean that one.
func tsConstant(f *source.File, ident string) (int, bool) {
	skeleton, q := f.Skeleton(), regexp.QuoteMeta(ident)
	if !isIdent(ident) || isBound(skeleton, q) {
		return 0, false
	}
	loc := cachedRegexp(`(?m)^(?:export\s+)?const\s+` + q + `\s*(?::[^=\n]+)?=\s*`).FindStringIndex(skeleton)
	if loc == nil {
		return 0, false
	}
	return source.SkipSpace(f.Code(), loc[1]), true
}

// isBound reports whether the name (already quoted for a regexp) is a parameter, a local
// variable or part of a destructuring.
func isBound(skeleton, q string) bool {
	return cachedRegexp(`(?m)` +
		`\((?:[^()]*[^\w$.()])?` + q + `\b[^()]*\)\s*(?::\s*[\w$<>\[\]| .]+)?(?:=>|\{)` + // (a, name) => and name() {
		`|(?:^|[^\w$.])` + q + `\s*=>` + // name =>
		`|\b(?:const|let|var)\s*[\{\[][^=;]*\b` + q + `\b` + // const { name } = and for (const [name] of
		`|^[ \t]+(?:const|let|var)\s+` + q + `\b`).MatchString(skeleton)
}

// tsRegisteredName is the name of a tool registered with something other than a literal: a
// string constant of the file, or an imported constant, whose own name then stands for it.
func tsRegisteredName(f *source.File, arg string) (string, bool) {
	s := f.Code()
	if at, ok := tsConstant(f, arg); ok {
		name, _, ok := source.ParseStringLiteral(s, at, source.TypeScript)
		return name, ok
	}
	if tsScreamingRe.MatchString(arg) && importsConstant(s, arg) {
		return arg, true
	}
	return "", false
}

// importsConstant reports whether the code imports name from a module of the project.
func importsConstant(code, name string) bool {
	return cachedRegexp(`(?m)^[ \t]*import\s*\{[^}]*\b` + regexp.QuoteMeta(name) + `\b[^}]*\}\s*from\s*["']\.`).MatchString(code)
}

// tsObjectConstant returns the span of the object that a constant of the file holds.
func tsObjectConstant(f *source.File, ident string) (from, to int, ok bool) {
	at, ok := tsConstant(f, strings.TrimSpace(ident))
	s := f.Code()
	if !ok || at >= len(s) || s[at] != '{' {
		return 0, 0, false
	}
	close := source.MatchClose(s, at, source.TypeScript)
	if close < 0 {
		return 0, 0, false
	}
	return at, close + 1, true
}
