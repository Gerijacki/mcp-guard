package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

var (
	// ToolMetadata(, registry.Entry(: a call that may build the description of a tool.
	pyRegistryCtorRe = regexp.MustCompile(`\b(?:[A-Za-z_]\w*\.)*[A-Z]\w*\s*\(`)
	pyHandlerRefRe   = regexp.MustCompile(`^(?:self\.)?([A-Za-z_]\w*)$`)
)

// pyRegisteredHandlers finds the tools of a project registry, which builds one object per
// tool and hands it the function to run:
//
//	ToolMetadata(name=..., input_schema=..., handler=self.read_file)
//
// All three arguments are required: "handler=" alone is what loggers and web routes take.
func pyRegisteredHandlers(f *source.File, tools []source.Tool) []source.Tool {
	s, k := f.Code(), f.Skeleton()
	if !strings.Contains(k, "handler") {
		return tools
	}
	for _, m := range pyRegistryCtorRe.FindAllStringIndex(k, -1) {
		open := m[1] - 1
		close := source.MatchClose(s, open, source.Python)
		if close < 0 || !strings.Contains(k[open:close], "handler") {
			continue
		}
		args := map[string]source.Segment{}
		for _, seg := range source.SplitArgs(s, open+1, close, source.Python) {
			if key, _, ok := strings.Cut(seg.Text(s), "="); ok {
				args[strings.TrimSpace(key)] = seg
			}
		}
		value := func(key string) string {
			_, v, _ := strings.Cut(args[key].Text(s), "=")
			return strings.TrimSpace(v)
		}
		_, snake := args["input_schema"]
		_, camel := args["inputSchema"]
		ref := pyHandlerRefRe.FindStringSubmatch(value("handler"))
		if _, named := args["name"]; !named || ref == nil || !snake && !camel {
			continue
		}
		// Two functions of that name: which one runs is a guess, so neither is taken.
		defRe := cachedRegexp(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(` + regexp.QuoteMeta(ref[1]) + `)[ \t]*\(`)
		defs := defRe.FindAllStringSubmatchIndex(k, 2)
		if len(defs) != 1 {
			continue
		}
		fn, ok := pyFunction(f, defs[0])
		if !ok {
			continue
		}
		t := source.Tool{
			Name: fn.name, Description: fn.doc, DescriptionLine: fn.docLine,
			Params: fn.params, FixedParams: fn.fixed, ParamDescriptions: fn.paramDescs,
			Annotations: parseHints(s[open+1 : close]), Line: f.LineAt(m[0]),
		}
		f.SetBody(&t, fn.bodyFrom, fn.bodyTo)
		if v, _, ok := source.ParseStringLiteral(value("name"), 0, source.Python); ok {
			t.Name = v
		}
		if _, described := args["description"]; described {
			if v, _, ok := source.ParseStringLiteral(value("description"), 0, source.Python); ok {
				t.Description, t.DescriptionLine = v, f.LineAt(args["description"].Start)
			}
			t.DescriptionDynamic = t.Description == ""
		}
		if !hasTool(tools, t.Name) {
			tools = append(tools, t)
		}
	}
	return tools
}
