package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Projects often wrap the SDK in a constructor of their own that takes the name, the
// description and a typed handler: MustTool("list_teams", "Search teams.", listTeams, ...).
var goToolCtorCallRe = regexp.MustCompile(`\b(?:Must|New|Convert|Register|Add|Define)\w*Tool\s*(?:\[[^\]]*\])?\s*\(`)

// goConstructedTools reads those calls. Both texts must be literals and the third argument a
// handler: a function literal or a named function, in a file that speaks of MCP.
func goConstructedTools(f *source.File, consumed map[int]bool) []source.Tool {
	s, skeleton := f.Code(), f.Skeleton()
	if !strings.Contains(f.Content, "mcp") {
		return nil
	}
	var tools []source.Tool
	for _, m := range goToolCtorCallRe.FindAllStringIndex(skeleton, -1) {
		if goDeclaresMethod(s, m[0]) || strings.HasPrefix(s[m[0]:], "AddTool") {
			continue // AddTool is the SDKs' own, read above
		}
		open := m[1] - 1
		closing := source.MatchClose(s, open, source.Go)
		if closing < 0 {
			continue
		}
		args := source.SplitArgs(s, open+1, closing, source.Go)
		if len(args) < 3 {
			continue
		}
		name, _, ok := source.ParseStringLiteral(s, source.SkipSpace(s, args[0].Start), source.Go)
		if !ok {
			continue
		}
		at := source.SkipSpace(s, args[1].Start)
		description, _, ok := source.ParseStringLiteral(s, at, source.Go)
		if !ok {
			continue
		}
		handler := strings.TrimSpace(args[2].Text(s))
		params, from, to, resolved := goHandler(f, args[2])
		// A handler in another file of the package is still a tool, without a body here.
		if !resolved && (!goFuncRefRe.MatchString(handler) || handler == "nil" || handler == "true" || handler == "false") {
			continue
		}
		t := source.Tool{
			Name: name, Description: description, DescriptionLine: f.LineAt(at),
			Line: f.LineAt(m[0]), Annotations: parseHints(s[open : closing+1]), Unregistered: true,
		}
		if resolved {
			t.Params = params
			f.SetBody(&t, from, to)
		}
		consumed[goDefStart(s, m[0])] = true
		tools = append(tools, t)
	}
	return tools
}

var goFuncRefRe = regexp.MustCompile(`^(?:[a-z]\w*\.)?[A-Za-z_]\w*$`)
