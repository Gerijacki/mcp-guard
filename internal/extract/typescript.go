package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

var (
	// server.tool("name", ...), server.registerTool("name", {...}, handler), and the resource
	// and prompt variants of both.
	tsToolRe = regexp.MustCompile(`\.\s*(tool|registerTool|resource|registerResource|prompt|registerPrompt)\s*\(`)
	// fastmcp (punkpeye): server.addTool({ name, description, parameters, execute })
	tsAddToolRe = regexp.MustCompile(`\.\s*addTool\s*\(\s*\{`)
	tsExecuteRe = regexp.MustCompile(`\bexecute\s*(?::|\()`)
	// server.setRequestHandler(CallToolRequestSchema, async (request) => {...}), and the
	// method-string form of SDK v2: setRequestHandler("tools/call", ...)
	tsCallHandlerRe = regexp.MustCompile(`setRequestHandler\s*\(\s*(?:CallToolRequestSchema|["'](tools/call|resources/read|prompts/get)["'])\s*,`)
	// import { tool } from "@anthropic-ai/claude-agent-sdk"
	tsAgentSDKRe  = regexp.MustCompile(`import\s*\{([^}]*)\}\s*from\s*["']@anthropic-ai/claude-agent-sdk["']`)
	tsAgentToolRe = regexp.MustCompile(`(?:^|,)\s*tool(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*(?:,|$)`)
	// name: tool({ ..., execute }), or a wrapper such as injectableTool: MCP servers that keep
	// their tools in an object. Only in files that import an MCP package, and not the Vercel
	// AI SDK, whose tool() has the same shape.
	tsKeyedToolRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*:\s*(?:tool|[a-z][\w$]*Tool)\s*\(\s*\{`)
	tsMCPImportRe = regexp.MustCompile(`\bfrom\s*["'](?:@modelcontextprotocol/|@supabase/mcp-utils)`)
	tsAISDKRe     = regexp.MustCompile(`\bfrom\s*["']ai["']`)
	// { name: "x", description: "...", inputSchema: {...} } objects (list_tools style)
	tsNameKeyRe  = regexp.MustCompile(`\bname\s*:\s*`)
	tsDescribeRe = regexp.MustCompile(`\.describe\s*\(`)
	tsFuncDeclRe = `(?:function\s*\*?\s*%s\s*\(|(?:const|let|var)\s+%s\s*(?::[^=]+)?=\s*)`
)

func extractTypeScript(f *source.File) []source.Tool {
	s := f.Code()
	var tools []source.Tool

	registrations := tsToolRe.FindAllStringSubmatchIndex(f.Skeleton(), -1)
	registrations = append(registrations, tsAgentToolCalls(f)...)
	wrapped, descriptionAt := tsWrapperCalls(f)
	registrations = append(registrations, wrapped...)
	for _, m := range registrations {
		kind := ""
		switch s[m[2]:m[3]] {
		case "resource", "registerResource":
			kind = "resource"
		case "prompt", "registerPrompt":
			kind = "prompt"
		}
		receiver := ""
		if s[m[0]] == '.' { // server.tool(...)
			receiver = tsReceiver(s, m[0])
		} else { // a bare tool(...): the match may include the preceding byte
			m[0] = m[2]
		}
		m = []int{m[0], m[1]}
		open := m[1] - 1
		close := source.MatchClose(s, open, source.TypeScript)
		if close < 0 {
			continue
		}
		args := source.SplitArgs(s, open+1, close, source.TypeScript)
		if len(args) < 2 {
			continue
		}
		name, _, ok := source.ParseStringLiteral(s, args[0].Start, source.TypeScript)
		if !ok {
			name, ok = tsRegisteredName(f, strings.TrimSpace(args[0].Text(s)))
		}
		if !ok {
			continue
		}
		t := source.Tool{Name: name, Line: f.LineAt(m[0]), Kind: kind, Receiver: receiver}
		last := args[len(args)-1]
		mid := s[args[0].End:last.Start]
		midStart := args[0].End
		configured := false // the configuration is a constant of its own
		if len(args) >= 3 && kind != "resource" {
			if from, to, ok := tsObjectConstant(f, args[1].Text(s)); ok {
				mid, midStart, configured = s[from:to], from, true
			}
		}
		at := 1
		if i, ok := descriptionAt[m[0]]; ok && i < len(args) {
			at = i
		}
		if len(args) >= 3 && kind != "resource" { // a resource's second argument is its URI, not a description
			if d, end, ok := source.ParseStringLiteral(s, args[at].Start, source.TypeScript); ok && source.SkipSpace(s, end) >= args[at].End {
				t.Description, t.DescriptionLine = d, f.LineAt(source.SkipSpace(s, args[at].Start))
			}
		}
		if t.Description == "" {
			if d, off, ok := keyString(mid, "description", source.TypeScript); ok {
				t.Description, t.DescriptionLine = d, f.LineAt(midStart+off)
			}
		}
		// server.tool("x", DESCRIPTION, schema, handler): the second argument is not a literal.
		if t.Description == "" && !configured && len(args) >= 3 && kind != "resource" && !strings.HasPrefix(strings.TrimSpace(args[1].Text(s)), "{") {
			t.DescriptionDynamic = true
		}
		if t.Description == "" && hasKey(mid, "description") {
			t.DescriptionDynamic = true
		}
		t.Annotations = parseHints(mid)
		t.FixedParams = tsFixedParams(mid)
		t.ParamDescriptions = allStrings(mid, tsDescribeRe, source.TypeScript)
		if params, from, to, ok := tsHandler(f, last.Start, last.End); ok {
			t.Params = params
			f.SetBody(&t, from, to)
		} else if ident := strings.TrimSpace(s[last.Start:last.End]); isIdent(ident) {
			if off, ok := tsResolveFunc(s, ident); ok {
				if params, from, to, ok := tsHandler(f, off, len(s)); ok {
					t.Params = params
					f.SetBody(&t, from, to)
				}
			}
		}
		tools = append(tools, t)
	}

	for _, m := range tsAddToolRe.FindAllStringIndex(f.Skeleton(), -1) {
		open := m[1] - 1 // the "{" of the options object
		close := source.MatchClose(s, open, source.TypeScript)
		if close < 0 {
			continue
		}
		name, _, ok := keyString(s[open:close+1], "name", source.TypeScript)
		if !ok || hasTool(tools, name) {
			continue
		}
		tools = append(tools, tsObjectTool(f, name, m[0], open, close))
	}

	if tsMCPImportRe.MatchString(s) && !tsAISDKRe.MatchString(s) {
		for _, m := range tsKeyedToolRe.FindAllStringSubmatchIndex(f.Skeleton(), -1) {
			open := m[1] - 1
			close := source.MatchClose(s, open, source.TypeScript)
			if close < 0 || !tsExecuteRe.MatchString(s[open:close]) {
				continue
			}
			if name := s[m[2]:m[3]]; !hasTool(tools, name) {
				t := tsObjectTool(f, name, m[0], open, close)
				// The description often comes from a spread definition object.
				t.DescriptionDynamic = t.Description == ""
				tools = append(tools, t)
			}
		}
	}

	skeleton := f.Skeleton()
	for _, m := range tsCallHandlerRe.FindAllStringSubmatchIndex(s, -1) {
		if skeleton[m[0]] != s[m[0]] {
			continue // inside a string literal
		}
		open := m[0] + strings.IndexByte(s[m[0]:m[1]], '(')
		close := source.MatchClose(s, open, source.TypeScript)
		if close < 0 {
			continue
		}
		args := source.SplitArgs(s, open+1, close, source.TypeScript)
		if len(args) < 2 {
			continue
		}
		if params, from, to, ok := tsWrappedHandler(f, args[1], 0); ok {
			t := source.Tool{
				Name: "CallToolRequestSchema handler", Line: f.LineAt(m[0]), Dispatcher: true,
				Annotations: map[string]string{},
			}
			if m[2] >= 0 {
				method := s[m[2]:m[3]]
				t.Name = method + " handler"
				switch method {
				case "resources/read":
					t.Kind = "resource"
				case "prompts/get":
					t.Kind = "prompt"
				}
			}
			// Only the request carries model input; the second argument is the SDK context.
			t.Params = params[:min(len(params), 1)]
			f.SetBody(&t, from, to)
			tools = append(tools, t)
		}
	}

	// Plain tool definition objects: { name: "x", description: "...", inputSchema: ... }.
	names := tsNameKeyRe.FindAllStringIndex(s, -1)
	for i, m := range names {
		name, _, ok := source.ParseStringLiteral(s, m[1], source.TypeScript)
		if !ok || hasTool(tools, name) {
			continue
		}
		end := len(s)
		if i+1 < len(names) {
			end = names[i+1][0]
		}
		end = min(end, m[1]+4000)
		// Stay inside the object that holds the name: new McpServer({ name, version }) must
		// not borrow the inputSchema of the registration that follows it.
		end = enclosingEnd(skeleton, m[1], end)
		seg := s[m[1]:end]
		object, runnable := tsToolObject(f, m[0])
		if runnable {
			seg = s[object.open : object.close+1] // nested "name" keys do not cut it short
		} else if !strings.Contains(seg, "inputSchema") && !strings.Contains(seg, "input_schema") {
			continue
		}
		t := source.Tool{Name: name, Line: f.LineAt(m[0]), Annotations: parseHints(seg),
			ParamDescriptions: schemaDescriptions(seg, source.TypeScript)}
		segStart := m[1]
		if runnable {
			segStart = object.open
		}
		if d, off, ok := keyString(seg, "description", source.TypeScript); ok {
			t.Description, t.DescriptionLine = d, f.LineAt(segStart+off)
		}
		t.DescriptionDynamic = t.Description == "" && hasKey(seg, "description")
		if runnable {
			setToolHandler(f, &t, object)
		}
		tools = append(tools, t)
	}
	return tools
}

// tsObjectTool reads a tool declared as an object with an execute member: the object spans
// s[open:close+1] and the declaration starts at offset at.
func tsObjectTool(f *source.File, name string, at, open, close int) source.Tool {
	obj := f.Code()[open : close+1]
	t := source.Tool{Name: name, Line: f.LineAt(at), Annotations: parseHints(obj), ParamDescriptions: allStrings(obj, tsDescribeRe, source.TypeScript)}
	if d, off, ok := keyString(obj, "description", source.TypeScript); ok {
		t.Description, t.DescriptionLine = d, f.LineAt(open+off)
	}
	t.DescriptionDynamic = t.Description == "" && hasKey(obj, "description")
	if loc := tsExecuteRe.FindStringIndex(obj); loc != nil {
		start := open + loc[1]
		if obj[loc[1]-1] == '(' {
			start-- // method shorthand: execute(args) { ... }
		}
		if params, from, to, ok := tsHandler(f, start, close); ok {
			t.Params = params
			f.SetBody(&t, from, to)
		}
	}
	return t
}

// tsAgentToolCalls finds calls to the Claude Agent SDK's tool(name, description, schema,
// handler), under whatever name the file imports it. The indices have the shape of tsToolRe's.
func tsAgentToolCalls(f *source.File) [][]int {
	imp := tsAgentSDKRe.FindStringSubmatch(f.Code())
	if imp == nil {
		return nil
	}
	spec := tsAgentToolRe.FindStringSubmatch(strings.TrimSpace(imp[1]))
	if spec == nil {
		return nil
	}
	name := "tool"
	if spec[1] != "" {
		name = spec[1]
	}
	re := cachedRegexp(`(?:^|[^.\w$])(` + regexp.QuoteMeta(name) + `)\s*\(`)
	return re.FindAllStringSubmatchIndex(f.Skeleton(), -1)
}

// enclosingEnd returns the offset of the "}" that closes the object around from, or end.
func enclosingEnd(skeleton string, from, end int) int {
	depth := 0
	for i := from; i < end; i++ {
		switch skeleton[i] {
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return end
}

// skipTSType returns the offset just past the type annotation that starts at i: what follows
// is the "{" or "=>" of the function body, or whatever else ends the declaration.
func skipTSType(s string, i int) int {
	for i < len(s) {
		i = source.SkipSpace(s, i)
		if i >= len(s) {
			break
		}
		switch c := s[i]; {
		case c == '{' || c == '[' || c == '(' || c == '"' || c == '\'':
			if c == '"' || c == '\'' {
				_, end, ok := source.ParseStringLiteral(s, i, source.TypeScript)
				if !ok {
					return i
				}
				i = end
			} else if close := source.MatchClose(s, i, source.TypeScript); close > 0 {
				i = close + 1
			} else {
				return i
			}
		case isIdentByte(c):
			for i < len(s) && (isIdentByte(s[i]) || s[i] == '.') {
				i++
			}
		default:
			return i
		}
		// What may follow a type atom and still belong to the type.
		for i < len(s) {
			j := source.SkipSpace(s, i)
			if j >= len(s) {
				return j
			}
			if s[j] == '<' {
				depth := 0
				for ; j < len(s); j++ {
					if s[j] == '<' {
						depth++
					} else if s[j] == '>' && s[j-1] != '=' {
						if depth--; depth == 0 {
							break
						}
					}
				}
				i = min(j+1, len(s))
				continue
			}
			if strings.HasPrefix(s[j:], "[]") {
				i = j + 2
				continue
			}
			break
		}
		j := source.SkipSpace(s, i)
		switch {
		case j < len(s) && (s[j] == '|' || s[j] == '&'):
			i = j + 1
		case strings.HasPrefix(s[j:], "is ") || strings.HasPrefix(s[j:], "extends "):
			i = j + strings.IndexByte(s[j:], ' ')
		case strings.HasPrefix(s[j:], "=>") && s[i-1] == ')': // a function type: (a) => void
			i = j + 2
		default:
			return j
		}
	}
	return i
}

var tsFixedRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*:\s*z\s*\.\s*(?:coerce\s*\.\s*)?(?:number|boolean|bigint|enum|nativeEnum|literal|int)\b`)

// tsFixedParams returns the keys of a zod schema declared as numbers, booleans, enums or literals.
func tsFixedParams(schema string) []string {
	var out []string
	for _, m := range tsFixedRe.FindAllStringSubmatch(schema, -1) {
		out = append(out, m[1])
	}
	return out
}

// tsReceiver returns the identifier chain just before the "." at dot ("server", "this.server").
func tsReceiver(s string, dot int) string {
	i := dot
	for i > 0 && (isIdentByte(s[i-1]) || s[i-1] == '.' || s[i-1] == '?' || s[i-1] == '!') {
		i--
	}
	return strings.TrimRight(s[i:dot], ".?!")
}

// tsHandler parses a function expression in s[off:limit] (arrow function, function
// expression or declaration) and returns its parameter names and body byte range.
// tsWrapperRe matches a handler given to a call, such as withLogging(async (request) => ...).
var tsWrapperRe = regexp.MustCompile(`^\s*(?:[A-Za-z_$][\w$]*\s*\.\s*)*([A-Za-z_$][\w$]*)\s*\(`)

const maxWrappers = 3

// tsWrappedHandler is tsHandler for a handler that may be wrapped in other calls.
func tsWrappedHandler(f *source.File, arg source.Segment, depth int) ([]string, int, int, bool) {
	s := f.Code()
	m := tsWrapperRe.FindStringSubmatchIndex(s[arg.Start:arg.End])
	if m == nil || s[arg.Start+m[2]:arg.Start+m[3]] == "async" || s[arg.Start+m[2]:arg.Start+m[3]] == "function" {
		return tsHandler(f, arg.Start, arg.End)
	}
	open := arg.Start + m[1] - 1
	close := source.MatchClose(s, open, source.TypeScript)
	if close < 0 || depth >= maxWrappers {
		return nil, 0, 0, false
	}
	for _, inner := range source.SplitArgs(s, open+1, close, source.TypeScript) {
		if params, from, to, ok := tsWrappedHandler(f, inner, depth+1); ok && strings.Contains(s[inner.Start:from], "=>") {
			return params, from, to, ok
		}
	}
	return nil, 0, 0, false
}

func tsHandler(f *source.File, off, limit int) ([]string, int, int, bool) {
	s := f.Code()
	i := source.SkipSpace(s, off)
	if strings.HasPrefix(s[i:], "async") && i+5 < len(s) && !isIdentByte(s[i+5]) {
		i = source.SkipSpace(s, i+5)
	}
	if strings.HasPrefix(s[i:], "function") {
		i = source.SkipSpace(s, i+len("function"))
		if i < len(s) && s[i] == '*' {
			i = source.SkipSpace(s, i+1)
		}
		for i < len(s) && isIdentByte(s[i]) {
			i++
		}
		i = source.SkipSpace(s, i)
	}
	if i >= len(s) {
		return nil, 0, 0, false
	}
	var params []string
	switch {
	case s[i] == '(':
		close := source.MatchClose(s, i, source.TypeScript)
		if close < 0 {
			return nil, 0, 0, false
		}
		params = jsParams(s[i+1 : close])
		i = close + 1
		if j := source.SkipSpace(s, i); j < len(s) && s[j] == ':' {
			i = skipTSType(s, j+1) // a return type such as Promise<{ a: string }> is not the body
		}
	case isIdentByte(s[i]):
		j := i
		for j < len(s) && isIdentByte(s[j]) {
			j++
		}
		params = []string{s[i:j]}
		i = j
	default:
		return nil, 0, 0, false
	}
	// Find the body: the first "=>" or "{" after the parameter list (skipping a return type).
	for j := i; j < len(s) && j < limit; j++ {
		switch {
		case s[j] == '=' && j+1 < len(s) && s[j+1] == '>':
			k := source.SkipSpace(s, j+2)
			if k < len(s) && s[k] == '{' {
				if close := source.MatchClose(s, k, source.TypeScript); close > 0 {
					return params, k + 1, close, true
				}
			}
			return params, k, max(k+1, tsExpressionEnd(f.Skeleton(), k, limit)), true
		case s[j] == '{':
			if close := source.MatchClose(s, j, source.TypeScript); close > 0 {
				return params, j + 1, close, true
			}
			return nil, 0, 0, false
		case s[j] == ';' || s[j] == ',':
			return nil, 0, 0, false
		}
	}
	return nil, 0, 0, false
}

// tsExpressionEnd returns the offset just past the expression that starts at from: the body of
// an arrow function without braces. It stops at a ";", at a bracket that closes something
// opened before, or at a line break after which the expression does not go on (code without
// semicolons). s has comments and the contents of strings blanked.
func tsExpressionEnd(s string, from, limit int) int {
	depth, last := 0, from // last: just past the last byte that is not a space
	for i := from; i < min(limit, len(s)); i++ {
		switch c := s[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return last
			}
		case ';':
			if depth == 0 {
				return last
			}
		case '\n':
			if depth == 0 && last > from && !strings.ContainsRune("=+-*/%&|^!?:,<>.", rune(s[last-1])) {
				next := source.SkipSpace(s, i)
				if next >= len(s) || !strings.ContainsRune(".?:+-*/%&|=<>^,", rune(s[next])) {
					return last
				}
			}
		}
		if c := s[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			last = i + 1
		}
	}
	return last
}

// tsResolveFunc finds the declaration of a named handler function in the file.
func tsResolveFunc(s, name string) (int, bool) {
	q := regexp.QuoteMeta(name)
	re := cachedRegexp(strings.ReplaceAll(tsFuncDeclRe, "%s", q))
	loc := re.FindStringIndex(s)
	if loc == nil {
		return 0, false
	}
	if strings.HasPrefix(s[loc[0]:], "function") {
		return loc[0], true
	}
	return loc[1], true
}

// jsParams extracts parameter identifiers, flattening destructuring patterns:
// "({ path, content }: Args, extra)" -> [path content extra].
func jsParams(inner string) []string {
	var out []string
	open := 0 // unclosed "<": "a: Record<string, unknown>" is one parameter
	for _, seg := range source.SplitArgs(inner, 0, len(inner), source.TypeScript) {
		p := strings.TrimPrefix(seg.Text(inner), "...")
		continued := open > 0
		open += strings.Count(p, "<") - strings.Count(p, ">") + strings.Count(p, "=>")
		if continued {
			continue
		}
		if p == "" {
			continue
		}
		if p[0] == '{' || p[0] == '[' {
			close := source.MatchClose(p, 0, source.TypeScript)
			if close < 0 {
				continue
			}
			pat := p[1:close]
			for _, part := range source.SplitArgs(pat, 0, len(pat), source.TypeScript) {
				q := strings.TrimPrefix(part.Text(pat), "...")
				if eq := strings.IndexByte(q, '='); eq >= 0 {
					q = q[:eq]
				}
				if colon := strings.IndexByte(q, ':'); colon >= 0 {
					out = append(out, source.Identifiers(q[colon+1:])...) // { path: p } binds p
					continue
				}
				if q = strings.TrimSpace(q); isIdent(q) {
					out = append(out, q)
				}
			}
			continue
		}
		j := 0
		for j < len(p) && isIdentByte(p[j]) {
			j++
		}
		if j > 0 {
			out = append(out, p[:j])
		}
	}
	return out
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isIdent(s string) bool {
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) {
			return false
		}
	}
	return true
}
