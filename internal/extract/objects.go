package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

var (
	tsMemberRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*[:(]`)
	// execute(toolCallId, params), the signature of agent frameworks other than MCP
	tsCallIDRe = regexp.MustCompile(`^_?(?:[Tt]oolCall)?[Ii]d\b`)
)

// toolObject is an object that declares a tool together with the function that runs it:
// { name, description, schema, handler }, on its own or passed to a defineTool helper.
type toolObject struct {
	open, close int // the braces
	handler     int // where the handler's definition starts
	schema      int // the ":" before the schema
}

// tsToolObject reads the object around the "name" member at offset at.
func tsToolObject(f *source.File, at int) (toolObject, bool) {
	s, skeleton := f.Code(), f.Skeleton()
	open, depth := -1, 0
	for i := at - 1; i >= 0; i-- {
		if c := skeleton[i]; c == '}' {
			depth++
		} else if c == '{' {
			if depth == 0 {
				open = i
				break
			}
			depth--
		}
	}
	if open < 0 {
		return toolObject{}, false
	}
	close := source.MatchClose(s, open, source.TypeScript)
	if close < 0 {
		return toolObject{}, false
	}
	members := tsMembers(skeleton, open, close)
	_, described := members["description"]
	schema := -1
	for _, key := range []string{"schema", "inputSchema", "parameters", "parametersSchema"} {
		if m, ok := members[key]; ok {
			schema = m
			break
		}
	}
	if !described || schema < 0 {
		return toolObject{}, false
	}
	for _, key := range []string{"handler", "execute"} {
		m, ok := members[key]
		if !ok {
			continue
		}
		if skeleton[m] == '(' { // method shorthand: handler(args) { ... }
			return toolObject{open, close, m, schema}, !takesCallID(f, m)
		}
		value := source.SkipSpace(s, m+1)
		end := value
		for end < close && isIdentByte(s[end]) {
			end++
		}
		if next := source.SkipSpace(s, end); end > value && (next >= close || s[next] == ',') {
			off, ok := tsResolveFunc(s, s[value:end])
			return toolObject{open, close, off, schema}, ok && !takesCallID(f, off)
		}
		return toolObject{open, close, value, schema}, !takesCallID(f, value)
	}
	return toolObject{}, false
}

// takesCallID reports whether the handler defined at off receives a call id before the
// arguments, as agent frameworks do: such an object is not an MCP tool.
func takesCallID(f *source.File, off int) bool {
	s := f.Code()
	open := strings.IndexByte(s[off:], '(')
	if open < 0 || open > 200 {
		return false
	}
	close := source.MatchClose(s, off+open, source.TypeScript)
	if close < 0 {
		return false
	}
	args := source.SplitArgs(s, off+open+1, close, source.TypeScript)
	return len(args) > 1 && tsCallIDRe.MatchString(strings.TrimSpace(args[0].Text(s)))
}

// tsMembers maps the keys of the object at skeleton[open:close] to the offset of the ":" or,
// for a method, of the "(" that follows them. Nested objects are not looked into.
func tsMembers(skeleton string, open, close int) map[string]int {
	members := map[string]int{}
	depth, from := 0, open+1
	scan := func(to int) {
		for _, m := range tsMemberRe.FindAllStringSubmatchIndex(skeleton[from:to], -1) {
			// A key follows the start of the object, a comma, or "async".
			before := strings.TrimRight(skeleton[open:from+m[0]], " \t\r\n")
			if strings.HasSuffix(before, "{") || strings.HasSuffix(before, ",") || strings.HasSuffix(before, "async") || strings.HasSuffix(before, "}") {
				members[skeleton[from+m[2]:from+m[3]]] = from + m[1] - 1
			}
		}
	}
	for i := open + 1; i < close; i++ {
		switch skeleton[i] {
		case '{', '[', '(':
			if depth == 0 {
				scan(i + 1) // the "(" of a method belongs to its key
			}
			depth++
		case '}', ']', ')':
			depth--
			if depth == 0 {
				from = i + 1
			}
		}
	}
	if depth == 0 {
		scan(close)
	}
	return members
}

// setToolHandler gives t the body of the object's handler. Only the first parameter carries
// what the model sent: the others are the server's own context.
func setToolHandler(f *source.File, t *source.Tool, o toolObject) {
	params, from, to, ok := tsHandler(f, o.handler, len(f.Code()))
	if !ok {
		return
	}
	s := f.Code()
	if i := strings.IndexByte(s[o.handler:from], '('); i >= 0 {
		open := o.handler + i
		if close := source.MatchClose(s, open, source.TypeScript); close > open {
			if args := source.SplitArgs(s, open+1, close, source.TypeScript); len(args) > 0 {
				params = jsParams(args[0].Text(s))
			}
		}
	}
	t.Params = params
	t.FixedParams = tsFixedParams(tsSchemaText(f, o))
	f.SetBody(t, from, to)
}

// tsSchemaText is the source of the object's schema: written in place, or held in a constant.
func tsSchemaText(f *source.File, o toolObject) string {
	s := f.Code()
	at := source.SkipSpace(s, o.schema+1)
	end := at
	for end < len(s) && isIdentByte(s[end]) {
		end++
	}
	if next := source.SkipSpace(s, end); end > at && next < len(s) && (s[next] == ',' || s[next] == '}') {
		value, ok := tsConstant(f, s[at:end])
		if !ok {
			return ""
		}
		at = value
	}
	open := strings.IndexAny(s[at:], "({")
	if open < 0 {
		return ""
	}
	close := source.MatchClose(s, at+open, source.TypeScript)
	if close < 0 {
		return ""
	}
	return s[at : close+1]
}
