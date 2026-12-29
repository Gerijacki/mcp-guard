package extract

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Some servers keep one tool per module: each file of a tools folder exports a schema and a
// handler, and a registry registers all of them with the SDK. The handler is usually built by a
// factory around the function that does the work, which is what is analyzed. Whether the
// project is an MCP server is only known once every file is read, so this records the
// candidate and the scanner decides.

var (
	tsSchemaExportRe  = regexp.MustCompile(`(?m)^export[ \t]+const[ \t]+schema[ \t]*[:=]`)
	tsHandlerExportRe = regexp.MustCompile(`(?m)^export[ \t]+const[ \t]+handler[ \t]*=`)
	tsLogicOptionRe   = regexp.MustCompile(`\blogicFunction\s*:`)
	tsBareIdentRe     = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	tsFuncValueRe     = regexp.MustCompile(`^(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)`)
)

func tsModuleTool(f *source.File) *source.Tool {
	if !slices.Contains(strings.Split(path.Dir(f.Path), "/"), "tools") {
		return nil
	}
	s, k := f.Code(), f.Skeleton()
	handler := tsHandlerExportRe.FindStringIndex(k)
	if handler == nil || !tsSchemaExportRe.MatchString(k) {
		return nil
	}
	base := path.Base(f.Path)
	t := &source.Tool{
		Name: strings.TrimSuffix(base, path.Ext(base)), Line: f.LineAt(handler[0]),
		// The description is in a manifest or the registry: it exists, out of sight.
		DescriptionDynamic: true, Annotations: map[string]string{}, HintsElsewhere: true,
		ParamDescriptions: allStrings(s, tsDescribeRe, source.TypeScript),
	}
	if params, from, to, ok := tsModuleHandler(f, handler[1]); ok {
		t.Params = params
		f.SetBody(t, from, to)
	}
	return t
}

// tsModuleHandler finds the function behind the handler expression that starts at off.
func tsModuleHandler(f *source.File, off int) ([]string, int, int, bool) {
	s := f.Code()
	off = source.SkipSpace(s, off)
	if tsFuncValueRe.MatchString(s[off:min(len(s), off+80)]) {
		return tsLogic(f, source.Segment{Start: off, End: len(s)})
	}
	open := strings.IndexByte(f.Skeleton()[off:], '(')
	if open < 0 {
		return nil, 0, 0, false
	}
	open += off
	close := source.MatchClose(s, open, source.TypeScript)
	if close < 0 {
		return nil, 0, 0, false
	}
	args := source.SplitArgs(s, open+1, close, source.TypeScript)
	// createTool({ logicFunction: x, ... }) names it; create(schema, x, getContext) does not.
	for _, arg := range args {
		if m := tsLogicOptionRe.FindStringIndex(f.Skeleton()[arg.Start:arg.End]); m != nil {
			start := source.SkipSpace(s, arg.Start+m[1])
			options := source.SplitArgs(s, start, arg.End-1, source.TypeScript)
			if len(options) == 0 {
				break
			}
			return tsLogic(f, options[0])
		}
	}
	for _, arg := range args {
		if params, from, to, ok := tsLogic(f, arg); ok {
			return params, from, to, ok
		}
	}
	return nil, 0, 0, false
}

// tsLogic resolves a function expression or the name of a function of the file. Its first
// parameter carries the model's input; the rest is injected by the factory.
func tsLogic(f *source.File, arg source.Segment) ([]string, int, int, bool) {
	s := f.Code()
	start, limit := source.SkipSpace(s, arg.Start), arg.End
	if name := arg.Text(s); tsBareIdentRe.MatchString(name) {
		at, ok := tsResolveFunc(s, name)
		if !ok || !tsFuncValueRe.MatchString(s[at:min(len(s), at+80)]) {
			return nil, 0, 0, false
		}
		start, limit = at, len(s)
	} else if !tsFuncValueRe.MatchString(name) {
		return nil, 0, 0, false
	}
	_, from, to, ok := tsHandler(f, start, limit)
	if !ok {
		return nil, 0, 0, false
	}
	first := tsFirstParam(s, start, from)
	return first, from, to, len(first) > 0
}

// tsFirstParam returns the names bound by the first parameter of the function at start.
func tsFirstParam(s string, start, bodyFrom int) []string {
	open := strings.IndexByte(s[start:bodyFrom], '(')
	if open < 0 {
		return jsParams(strings.TrimSpace(strings.TrimPrefix(strings.Split(s[start:bodyFrom], "=>")[0], "async")))
	}
	open += start
	close := source.MatchClose(s, open, source.TypeScript)
	if close < 0 {
		return nil
	}
	params := source.SplitArgs(s, open+1, close, source.TypeScript)
	if len(params) == 0 {
		return nil
	}
	return jsParams(params[0].Text(s))
}
