package extract

import (
	"regexp"
	"slices"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// const tool = (name, ...) => {...}, function tool(name, ...) {...}
var tsFuncNameRe = regexp.MustCompile(`\b(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(|function\s+([A-Za-z_$][\w$]*)\s*\()`)

// tsWrapperCalls finds the calls to the file's own registration wrappers: functions that hand
// their first parameter to server.tool or server.registerTool as the name and use their last
// one, the handler. The indices have the shape of tsToolRe's. descriptions maps the offset of
// each call to the position of the argument that holds the description.
func tsWrapperCalls(f *source.File) (calls [][]int, descriptions map[int]int) {
	s, skeleton := f.Code(), f.Skeleton()
	descriptions = map[int]int{}
	if !tsToolRe.MatchString(skeleton) {
		return nil, descriptions
	}
	for _, m := range tsFuncNameRe.FindAllStringSubmatchIndex(skeleton, -1) {
		group := 2
		if m[group] < 0 {
			group = 4
		}
		name := s[m[group]:m[group+1]]
		params, from, to, ok := tsHandler(f, m[1]-1, len(s))
		if !ok || len(params) < 2 || !source.ContainsIdent(s[from:to], params[len(params)-1]) {
			continue
		}
		inner := cachedRegexp(`\.\s*(?:tool|registerTool)\s*\(\s*` + regexp.QuoteMeta(params[0]) + `\s*,`)
		if !inner.MatchString(skeleton[from:to]) {
			continue
		}
		description := slices.Index(params, "description")
		if description < 0 {
			description = 1
		}
		call := cachedRegexp(`(?:^|[^.\w$])(` + regexp.QuoteMeta(name) + `)\s*\(`)
		for _, c := range call.FindAllStringSubmatchIndex(skeleton, -1) {
			calls = append(calls, c)
			descriptions[c[2]] = description
		}
	}
	return calls, descriptions
}
