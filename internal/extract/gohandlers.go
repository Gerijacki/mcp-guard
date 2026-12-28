package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Both Go SDKs give handlers a signature nothing else has: a request type of the SDK in, its
// result type out. That finds handlers registered in another file, or through a variable.
var (
	goHandlerDeclRe   = regexp.MustCompile(`(?m)^func\s*(?:\([^)\n]*\)\s*)?([A-Za-z_]\w*)\s*\(`)
	goRequestParamRe  = regexp.MustCompile(`^([A-Za-z_]\w*)\s+(\*)?\w*mcp\w*\.(CallTool|GetPrompt|ReadResource)Request$`)
	goHandlerResultRe = regexp.MustCompile(`\b\w*mcp\w*\.(?:CallToolResult|GetPromptResult|ReadResourceResult|ResourceContents)\b`)
)

// goHandlers returns the handlers of f that are not already the body of one of its tools.
func goHandlers(f *source.File) []source.Tool {
	s := f.Code()
	linked := map[int]bool{}
	for _, t := range f.Tools {
		if t.HasBody() {
			linked[t.BodyFrom] = true
		}
	}
	var out []source.Tool
	for _, m := range goHandlerDeclRe.FindAllStringSubmatchIndex(f.Skeleton(), -1) {
		paren := m[1] - 1
		close := source.MatchClose(s, paren, source.Go)
		if close < 0 {
			continue
		}
		t := source.Tool{Name: s[m[2]:m[3]], Line: f.LineAt(m[0]), Annotations: map[string]string{}}
		segs := source.SplitArgs(s, paren+1, close, source.Go)
		for i, seg := range segs {
			p := goRequestParamRe.FindStringSubmatch(strings.TrimSpace(seg.Text(s)))
			if p == nil {
				continue
			}
			t.Params = []string{p[1]}
			switch p[3] {
			case "GetPrompt":
				t.Kind = "prompt"
			case "ReadResource":
				t.Kind = "resource"
			}
			// The official SDK passes the typed arguments after the request.
			if p[2] == "*" && i+1 < len(segs) {
				t.Params = append(t.Params, goParams(segs[i+1].Text(s))...)
			}
		}
		if t.Params == nil {
			continue
		}
		_, from, to, ok := goFuncAt(f, paren)
		if !ok || linked[from] || !goHandlerResultRe.MatchString(s[close:from]) {
			continue
		}
		f.SetBody(&t, from, to)
		out = append(out, t)
	}
	return out
}
