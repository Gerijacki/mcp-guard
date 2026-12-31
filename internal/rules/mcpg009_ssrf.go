package rules

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG009: a tool parameter chooses the host of an outgoing HTTP request (SSRF).
type ssrfRule struct{ ext extension }

type ssrfSink struct {
	re *regexp.Regexp
	// urlArgs lists the call arguments that may carry the URL (the first match wins).
	urlArgs []int
}

var ssrfSinks = map[source.Language][]ssrfSink{
	source.Python: {
		{re: regexp.MustCompile(`\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|stream)\s*\(`), urlArgs: []int{0}},
		{re: regexp.MustCompile(`\b(?:requests|httpx)\.request\s*\(`), urlArgs: []int{1, 0}},
		{re: regexp.MustCompile(`\b(?:client|session|http|http_client|async_client)\.(?:get|post|put|patch|delete|head|options|stream)\s*\(`), urlArgs: []int{0}},
		{re: regexp.MustCompile(`\b(?:client|session|http|http_client|async_client)\.request\s*\(`), urlArgs: []int{1, 0}},
		{re: regexp.MustCompile(`\burlopen\s*\(|\burllib\.request\.Request\s*\(|\burllib3\.PoolManager\(\)\.request\s*\(`), urlArgs: []int{0, 1}},
		{re: regexp.MustCompile(`\.goto\s*\(`), urlArgs: []int{0}},
		{re: regexp.MustCompile(`\b(?:api_context|request_context|page\.request|context\.request)\.(?:get|post|put|patch|delete|head|fetch)\s*\(`), urlArgs: []int{0}},
	},
	source.TypeScript: {
		{re: regexp.MustCompile(`(?:^|[^.\w$])fetch\s*\(|\baxios(?:\.(?:get|post|put|patch|delete|head|request))?\s*\(|\bgot(?:\.(?:get|post|put|patch|delete|stream))?\s*\(|\bky(?:\.(?:get|post|put|patch|delete))?\s*\(|\bundici\.(?:request|fetch)\s*\(|\bnode-?fetch\s*\(|\bsuperagent\.(?:get|post|put|delete)\s*\(`), urlArgs: []int{0}},
		{re: regexp.MustCompile(`\bhttps?\.(?:get|request)\s*\(`), urlArgs: []int{0}},
		// Playwright's APIRequestContext.
		{re: regexp.MustCompile(`\b(?:apiContext|apiRequestContext|requestContext|page\.request|context\.request)\.(?:get|post|put|patch|delete|head|fetch)\s*\(`), urlArgs: []int{0}},
		{re: regexp.MustCompile(`\.goto\s*\(`), urlArgs: []int{0}},
	},
	source.Go: {
		{re: regexp.MustCompile(`\bhttp\.(?:Get|Head)\s*\(|\bhttp\.(?:Post|PostForm)\s*\(|\bhttp\.DefaultClient\.(?:Get|Head|Post)\s*\(|\b(?:client|httpClient)\.(?:Get|Head|Post|PostForm)\s*\(`), urlArgs: []int{0}},
		{re: regexp.MustCompile(`\bhttp\.NewRequest\s*\(`), urlArgs: []int{1}},
		{re: regexp.MustCompile(`\bhttp\.NewRequestWithContext\s*\(`), urlArgs: []int{2}},
	},
}

var (
	// Evidence that the destination is restricted: allowlists, private-address checks, SSRF helpers.
	ssrfGuardRe = regexp.MustCompile(`(?i)allow(?:ed)?[_-]?(?:hosts?|domains?|urls?|origins?|list|schemes?)|\bALLOWED_\w+|whitelist|is_?private|is_?global|is_?loopback|\bipaddress\.|ip_?address\s*\(|\bisIP\s*\(|private[_-]?ip|ssrf|safe_?(?:url|fetch|request|get)|validate_?\w{0,20}?(?:url|host|domain|endpoint)|is_?(?:safe|allowed)_?(?:url|host|domain)|dns\.lookup|getaddrinfo|blocklist|denylist|netip\.`)
	// A literal scheme and authority at the start of the URL: only what follows "https://" up
	// to the first "/" decides the destination.
	literalOriginRe = regexp.MustCompile("^(?:[fFrRbB]{0,2})[\"'`]https?://([^/?#\"'`]*)")
	urlKeywordRe    = regexp.MustCompile(`^\s*(?:url|uri|endpoint|target)\s*=\s*([\s\S]*)$`)
)

func (ssrfRule) Meta() Meta {
	return Meta{
		ID:       "MCPG009",
		Name:     "server-side-request-forgery",
		Severity: finding.High,
		Summary:  "Tool parameter chooses the destination of an outgoing HTTP request",
		Description: "A model-controlled value is used as the URL (or its host) of an HTTP request made by the " +
			"server. The model, or a prompt injection it has read, can point the server at internal services " +
			"that the user's machine or network can reach but the agent should not: cloud metadata endpoints " +
			"(169.254.169.254), localhost admin panels, databases, other MCP servers. The response is then " +
			"returned to the model, so the attacker can read it.",
		Remediation: "Restrict destinations: parse the URL, require https and a host in an explicit allowlist, " +
			"resolve the host and refuse private, loopback and link-local addresses (and check again after " +
			"redirects, or disable them). If the tool only needs one API, build the URL from a constant base " +
			"and pass the model's value as a path or query parameter.",
		CWE:   []string{"CWE-918"},
		OWASP: []string{"MCP02:2025", "LLM06:2025", "ASI02:2026"},
	}
}

func (r ssrfRule) Check(f *source.File) []finding.Finding {
	return r.CheckTools(f, taintBodies(f))
}

// CheckTools runs the rule on the given tools (the file's tools plus helper views).
func (r ssrfRule) CheckTools(f *source.File, tools []source.Tool) []finding.Finding {
	sinks := ssrfSinks[f.Language]
	if sinks == nil {
		return nil
	}
	guardRe := r.ext.withSanitizers(ssrfGuardRe)
	if r.ext.sinks != nil {
		sinks = append(append([]ssrfSink(nil), sinks...), ssrfSink{re: r.ext.sinks, urlArgs: []int{0}})
	}
	if r.ext.sinks == nil && !containsAny(f.Content, "http", "fetch", "axios", "got", "ky", "undici", "superagent", "goto", "urlopen", "request", "Context") {
		return nil
	}
	builders := urlBuildersOf(f)
	var out []finding.Finding
	for _, t := range tools {
		t.FixedParams = append(slices.Clip(t.FixedParams), t.FixedHost...)
		guard, protected := newValueGuard(f, &t, guardRe)
		if protected {
			continue
		}
		stores := map[string]bool{} // clients of a cache or a database
		walkTaintWith(f, t, guardRe, propagates(t, builders), func(st source.Stmt, taint *taintSet) {
			if m := clientAssignRe.FindStringSubmatch(st.Text); m != nil {
				stores[m[1]] = storeClientRe.MatchString(m[2])
			}
			guard.apply(st.Text, taint)
			for _, s := range sinks {
				loc := s.re.FindStringIndex(st.Text)
				if loc == nil {
					continue
				}
				args := callArgs(st.Text, loc[1]-1, f.Language)
				if m := storeCallRe.FindStringSubmatch(st.Text[loc[0]:loc[1]]); m != nil && stores[m[1]] {
					continue
				}
				p := ""
				for _, i := range s.urlArgs {
					if i < len(args) {
						if p = urlHostTainted(builders.mask(args[i]), taint); p != "" {
							break
						}
					}
				}
				if p == "" {
					for _, a := range args { // url=... keyword argument
						if m := urlKeywordRe.FindStringSubmatch(a); m != nil {
							if p = urlHostTainted(builders.mask(m[1]), taint); p != "" {
								break
							}
						}
					}
				}
				if p == "" {
					continue
				}
				sev, extra := finding.High, ""
				if followsRedirects(st.Text) {
					sev, extra = finding.Critical, " and follows redirects"
				}
				out = append(out, newFinding(r.Meta(), f, st.Line, sev, t.Name, fmt.Sprintf(
					"%s %q sends an HTTP request to a URL controlled by the model (%q)%s without restricting hosts (server-side request forgery).",
					t.Noun(), t.Name, p, extra)))
				return
			}
		})
	}
	return out
}

// urlHostTainted returns the tainted identifier that decides where the URL points, or "".
// Only the host matters: `"https://api.example.com/" + id`, `${BASE}/items/${id}` and
// f"{BASE}/items/{id}" are controlled through their path, not through where they point.
func urlHostTainted(arg string, taint *taintSet) string {
	arg = strings.TrimSpace(arg)
	arg = strings.TrimSpace(strings.TrimPrefix(arg, "await "))
	if constTableRe.MatchString(arg) {
		return "" // SOURCE_URLS[key]: a lookup in a fixed table is an allowlist
	}
	if branches := ternaryBranches(arg); branches != nil { // the condition is not the URL
		if p := urlHostTainted(branches[0], taint); p != "" {
			return p
		}
		return urlHostTainted(branches[1], taint)
	}
	if base, ok := joinedBase(arg, taint); ok {
		return urlHostTainted(base, taint)
	}
	arg = encodedSegmentRe.ReplaceAllString(arg, "${1}")
	if host, ok := sprintfHost(arg); ok {
		return taint.find(host)
	}
	if m := literalOriginRe.FindStringSubmatch(arg); m != nil {
		authority := m[1]
		switch {
		case strings.ContainsAny(authority, "{%$"): // "https://{host}/x", "https://%s/x", "https://${host}/x"
			return taint.find(arg)
		case authority == "": // "https://" + host + "/x": what follows the scheme literal is the host
			rest := arg[len(m[0]):]
			if rest != "" && (rest[0] == '"' || rest[0] == '\'' || rest[0] == '`') {
				rest = rest[1:] // the closing quote of the scheme literal
			}
			return taint.find(urlHostPart(rest))
		}
		return ""
	}
	// base + path: the first operand decides the host when it is a plain variable.
	if first := trimmedBaseRe.ReplaceAllString(firstOperand(arg), "$1"); first != "" && plainOperandRe.MatchString(first) {
		return taint.find(first)
	}
	return taint.find(urlHostPart(arg))
}

// f"{BASE}{quote(x, ...)}.zip" with nothing left unencoded: such a value after the base holds no "/", "@" or
// "?", so it is a path segment and does not choose the host.
var encodedSegmentRe = regexp.MustCompile("^([fF]?[\"'`]\\$?\\{[^{}]*\\})\\$?\\{\\s*(?:encodeURIComponent\\([^(){}]*\\)|(?:[\\w.]*\\.)?quote\\([^(){}]*\\bsafe\\s*=\\s*(?:''|\"\")\\s*\\))\\s*\\}")

var joinCallRe = regexp.MustCompile(`^(?:[\w$]+\.)*_?(?:build_?[Uu]rl|buildURL|join_?[Uu]rl|url_?[Jj]oin)(\()[\s\S]*\)$`)

// joinedBase returns the base of build_url(base, "/path"): a path written from the root cannot
// move the request to another host, whatever is put after its first segment.
func joinedBase(arg string, taint *taintSet) (string, bool) {
	m := joinCallRe.FindStringSubmatchIndex(arg)
	if m == nil {
		return "", false
	}
	args := callArgs(arg, m[2], taint.lang)
	if len(args) != 2 {
		return "", false
	}
	path := strings.TrimLeft(strings.TrimSpace(args[1]), "fF")
	if len(path) < 3 || !strings.ContainsRune("\"'`", rune(path[0])) || path[1] != '/' {
		return "", false
	}
	rest := strings.TrimPrefix(path[2:], "$")
	switch {
	case strings.HasPrefix(rest, "/"): // "//host"
		return "", false
	case strings.HasPrefix(rest, "{"): // "/{x}" is "//host" when x starts with a slash
		end := strings.IndexByte(rest, '}')
		if end < 0 || taint.find(rest[:end]) != "" {
			return "", false
		}
	case strings.HasPrefix(rest, string(path[0])): // "/" + x
		return "", false
	}
	return args[0], true
}

var plainOperandRe = regexp.MustCompile(`^[A-Za-z_$][\w$.]*$`)

// firstOperand returns the text before the first top-level "+" of expr (outside strings and
// brackets), or "" when there is none.
func firstOperand(expr string) string {
	var quote byte
	depth := 0
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case quote != 0:
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == '+' && depth == 0:
			return strings.TrimSpace(expr[:i])
		}
	}
	return ""
}

// urlHostPart returns the leading part of a URL-building expression, up to the first "/", "?"
// or "#" that is part of a string literal (the end of the host). Interpolated and concatenated
// values before that slash are part of it; everything after it is path, query or fragment.
// An expression without such a slash is returned whole.
func urlHostPart(expr string) string {
	var quote byte
	interp := 0 // depth inside ${...} or {...} interpolations of a quoted string
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case quote == 0:
			if c == '"' || c == '\'' || c == '`' {
				quote = c
			}
		case interp > 0:
			switch c {
			case '{':
				interp++
			case '}':
				interp--
			}
		case c == '\\':
			i++
		case c == quote:
			quote = 0
		case c == '{' || (c == '$' && i+1 < len(expr) && expr[i+1] == '{'):
			if c == '$' {
				i++
			}
			interp = 1
		case c == '/' || c == '?' || c == '#':
			return expr[:i]
		}
	}
	return expr
}

// ssrfPropagates decides whether an assignment passes taint on for MCPG009. Building a URL
// from a constant (or untainted) host and a tainted path does not make the result a
// model-chosen destination; anything else keeps the default behavior.
func ssrfPropagates(stmt, rhs string, taint *taintSet) bool {
	r := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rhs), "await "))
	if constTableRe.MatchString(r) || urlPartsRe.MatchString(stmt) || keepsClean(stmt, r, taint) {
		return false
	}
	if taint.find(r) == "" || configuredDestination(r, taint) {
		return false
	}
	if branches := ternaryBranches(r); branches != nil {
		return ssrfPropagates(stmt, branches[0], taint) || ssrfPropagates(stmt, branches[1], taint)
	}
	// new URL(x) points where x does. With a second argument x may be relative to it.
	if m := newURLRe.FindStringIndex(r); m != nil {
		if args := callArgs(r, m[1]-1, source.TypeScript); len(args) == 1 {
			return ssrfPropagates(stmt, args[0], taint) // which may be a conditional
		}
	}
	if _, ok := sprintfHost(r); !ok && !urlBuildRe.MatchString(r) && !joinCallRe.MatchString(r) &&
		!trimmedBaseRe.MatchString(firstOperand(r)) {
		return true
	}
	return urlHostTainted(r, taint) != ""
}

var newURLRe = regexp.MustCompile(`^new\s+URL\s*\(`)

var (
	// newMetricsClient(ctx, uid): a client of the service the server is configured for.
	newClientRe   = regexp.MustCompile(`^(?:\w+\.)*[nN]ew\w*Client\s*\(`)
	destinationRe = regexp.MustCompile(`(?i)url|uri|host|endpoint|base|addr|server|target`)
	builtOnBaseRe = regexp.MustCompile(`(?i)^(?:\w+\.)*build\w*url\s*\(\s*((?:\w+\.)*\w*base_?url)\s*[,)]`)
	trimmedBaseRe = regexp.MustCompile(`^strings\.Trim(?:Right|Suffix)\(\s*([\w.]+)\s*,\s*"/"\s*\)$`)
)

// configuredDestination reports whether rhs, though it is given values of the model, leads
// where the server's own settings say.
func configuredDestination(rhs string, taint *taintSet) bool {
	if m := newClientRe.FindString(rhs); m != "" {
		return !destinationRe.MatchString(rhs[len(m):])
	}
	m := builtOnBaseRe.FindStringSubmatch(rhs)
	return m != nil && taint.find(m[1]) == ""
}

var (
	// client.get(x) on a client made by a cache or a database library is not a request.
	storeClientRe  = regexp.MustCompile(`(?i)cache|redis|memcache|mongo|dynamo|database`)
	clientAssignRe = regexp.MustCompile(`^(?:(?:const|let|var)\s+)?(client|session)\s*(?::\s*[\w.\[\]]+\s*)?(?::=|=)\s*([\s\S]+)$`)
	storeCallRe    = regexp.MustCompile(`^(client|session)\.`)
	// body.next, work.get("cited_by_api_url"): a link the API that was called returned.
	paginationRe = regexp.MustCompile(`^([A-Za-z_$][\w$]*)(?:\??\.[A-Za-z_$][\w$]*)*(?:\??\.next\b|(?:\.get\s*\(|\[)\s*["']\w+_api_url["'])`)
	// url = add_query_params(url, value): the helper extends the URL it is given.
	extendsURLRe = regexp.MustCompile(`^(?:[\w$]+\.)*_?(?:add|append|with)_?\w*\s*\(\s*([A-Za-z_$][\w$]*)\s*,`)
)

// isPaginationLink reports whether rhs reads such a link from something other than the
// model's own arguments object.
func isPaginationLink(rhs string, t source.Tool) bool {
	m := paginationRe.FindStringSubmatch(rhs)
	return m != nil && (t.Helper != "" || !contains(t.Params, m[1]))
}

// propagates is ssrfPropagates plus the links returned by the APIs a tool calls.
func propagates(t source.Tool, builders *urlBuilders) func(stmt, rhs string, taint *taintSet) bool {
	return func(stmt, rhs string, taint *taintSet) bool {
		r := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rhs), "await "))
		return !isPaginationLink(r, t) && ssrfPropagates(stmt, builders.mask(rhs), taint)
	}
}

// keepsClean reports whether stmt passes an untainted URL through a helper that adds to it.
func keepsClean(stmt, rhs string, taint *taintSet) bool {
	m := extendsURLRe.FindStringSubmatch(rhs)
	if m == nil || !strings.Contains(strings.ToLower(m[1]), "url") || taint.has[m[1]] {
		return false
	}
	ids, _, ok := assignment(stmt)
	return ok && len(ids) == 1 && ids[0] == m[1]
}

// urlPartsRe matches taking only what follows the host out of a parsed URL:
// const { pathname, search } = new URL(x, base), or new URL(x, base).pathname.
var urlPartsRe = regexp.MustCompile(`\{\s*(?:pathname|search|hash)(?:\s*,\s*(?:pathname|search|hash))*\s*,?\s*\}\s*=\s*new\s+URL\s*\(|=\s*new\s+URL\s*\([^;]*\)\.(?:pathname|search|hash)\s*;?\s*$`)

// constTableRe matches an index into an upper-case constant table: URLS[key], URLS.get(key).
var constTableRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,}\s*(?:\[|\.get\s*\()`)

// urlBuildRe matches string-building expressions: a string, f-string or template literal, or
// a concatenation that starts with a variable and a string.
var urlBuildRe = regexp.MustCompile("^(?:[fFrRbB]{0,2}[\"'`]|[A-Za-z_$][\\w$.]*\\s*\\+\\s*[\"'`])")

var followRe = regexp.MustCompile(`(?i)follow_redirects\s*=\s*True|allow_redirects\s*=\s*True|\bredirect\s*:\s*['"]follow['"]|maxRedirects\s*:\s*(?:[1-9]|\d{2,})`)

func followsRedirects(stmt string) bool { return followRe.MatchString(stmt) }
