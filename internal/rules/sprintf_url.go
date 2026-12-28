package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Go builds URLs with Sprintf, often inside url.Parse.
var sprintfURLRe = regexp.MustCompile(`^(?:url\.(?:Parse|ParseRequestURI)\s*\(\s*)?fmt\.Sprintf\s*\(`)

// sprintfHost returns the Sprintf arguments that decide where the URL points: those whose verbs
// come before the first "/" that follows the host in the format. ok is false when expr is not
// such a call, or the format does not say where the host ends.
func sprintfHost(expr string) (string, bool) {
	loc := sprintfURLRe.FindStringIndex(expr)
	if loc == nil {
		return "", false
	}
	args := callArgs(expr, loc[1]-1, source.Go)
	if len(args) == 0 {
		return "", false
	}
	format := strings.TrimSpace(args[0])
	if len(format) < 2 || (format[0] != '"' && format[0] != '`') {
		return "", false
	}
	format = format[1 : len(format)-1]
	start := 0
	if i := strings.Index(format, "://"); i >= 0 {
		start = i + len("://")
	}
	end := strings.IndexByte(format[start:], '/')
	if end < 0 {
		return "", false
	}
	verbs := strings.Count(strings.ReplaceAll(format[:start+end], "%%", ""), "%")
	return strings.Join(args[1:min(1+verbs, len(args))], ", "), true
}
