package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG018 also covers servers that speak JSON-RPC themselves, with no SDK transport. The MCP
// specification makes checking the Origin header their job. The HTTP handler, the dispatch and
// the guards are often in different files, so the handler is judged with what it imports.

// ImportRule is implemented by rules that judge a file together with the project files it
// imports.
type ImportRule interface {
	Rule
	// Imports reports whether CheckImports has anything to say about f.
	Imports(f *source.File) bool
	// CheckImports analyzes f with the files it imports, directly or not.
	CheckImports(f *source.File, imported []*source.File) []finding.Finding
}

var (
	httpEntryRe = map[source.Language]*regexp.Regexp{
		source.TypeScript: regexp.MustCompile(`\bexport\s+default\s+(?:async\s+)?function\s*\w*\s*\(\s*(?:\w+\s*:\s*(?:VercelRequest|NextApiRequest|IncomingMessage|Request)\b|req\w*\s*,\s*res\w*)` +
			`|\bexport\s+(?:async\s+)?function\s+POST\s*\(|\bexport\s+const\s+POST\s*=|\basync\s+fetch\s*\(\s*(?:req|request)\b` +
			`|\b(?:app|router)\.(?:post|all)\s*\(\s*["'\x60]|\bcreateServer\s*\(|\b(?:Deno|Bun)\.serve\s*\(`),
		source.Python: regexp.MustCompile(`@\w+\.(?:post|route|api_route)\s*\(|\bdef\s+do_POST\s*\(`),
	}
	// Answering both methods is serving tools: a client sends them and a proxy or middleware
	// watches the calls only.
	servesListRe = regexp.MustCompile(`(?:\bcase\s+|[=!]==?\s*)["']tools/list["']`)
	servesCallRe = regexp.MustCompile(`(?:\bcase\s+|[=!]==?\s*)["']tools/call["']`)
	toolReplyRe  = regexp.MustCompile(`\binputSchema\b|\bserverInfo\b`)
	// An SDK transport answers the requests, so it is the one to look at.
	sdkServerRe = map[source.Language]*regexp.Regexp{
		source.TypeScript: regexp.MustCompile(`["']@modelcontextprotocol/(?:sdk/)?server\b|["']mcp-handler["']|\bnew\s+\w*Transport\s*\(`),
		source.Python:     regexp.MustCompile(`(?m)^\s*(?:from|import)\s+(?:mcp\.server|fastmcp)\b`),
	}
	fetchMetadataRe = regexp.MustCompile(`(?i)sec-fetch-site`)
	// A request being authenticated. The word alone is not enough here: the imported files
	// include data and texts, where "auth" is just a key.
	requestAuthRe = regexp.MustCompile(`(?i)\b\w*(?:auth|jwt|bearer|passport|clerk|api_?key)\w*\??\s*(?:\(|\.\w)` +
		`|\bheaders\??\.authorization\b|\{[^{}\n]*\bauthorization\b[^{}\n]*\}\s*=` +
		`|\b(?:verify|check|validate)\w*(?:token|key|signature|session)\w*\s*\(` +
		`|\b(?:requireAuth|withAuth|isAuthenticated)\w*|\buse\s*\([^()\n]*auth` +
		`|\bDepends\s*\(\s*\w*(?:auth|token|key|user)|\blogin_required\b|\bHTTPBearer\b|\bAPIKeyHeader\b`)
	// The host of a URL the server calls says nothing about who is calling it.
	hostnameRe = regexp.MustCompile(`[\w$)\]]+\??\.hostname\b`)
	// The name of a credential header, handed to something that reads or compares it. A list of
	// the headers CORS allows is not one.
	credentialHeaderRe = regexp.MustCompile(`(?i)(?:\[|\()\s*(?:\w+\s*,\s*)?["'](?:authorization|x-api-key|cookie)["']`)
)

const handWrittenMessage = "Hand-written MCP HTTP server checks neither the Origin nor the Host header: a web page can call its tools from a visitor's browser (DNS rebinding)."

func (dnsRebindingRule) Imports(f *source.File) bool {
	entry := httpEntryRe[f.Language]
	return entry != nil && containsAny(f.Content, "export", "fetch", ".post", ".all", "createServer", ".serve", ".route", "do_POST") &&
		entry.MatchString(f.Content)
}

func (r dnsRebindingRule) CheckImports(f *source.File, imported []*source.File) []finding.Finding {
	entry := httpEntryRe[f.Language]
	if entry == nil {
		return nil
	}
	code := f.Code()
	loc := entry.FindStringIndex(code)
	if loc == nil {
		return nil
	}
	// Code has the comments blanked ("// TODO: check the Origin" is not a check) and Skeleton
	// the strings too: the guards of an imported file are far from its texts about auth.
	files := append([]*source.File{f}, imported...)
	if !slices.ContainsFunc(files, func(g *source.File) bool { return strings.Contains(g.Content, "tools/call") }) {
		return nil
	}
	var all, names strings.Builder
	for _, g := range files {
		all.WriteString(g.Code() + "\n")
		names.WriteString(g.Skeleton() + "\n")
	}
	whole := all.String()
	origin := hostnameRe.ReplaceAllStringFunc(rebindingOffRe.ReplaceAllString(whole, ""), func(m string) string {
		if owner, _, _ := strings.Cut(m, "."); strings.TrimSuffix(owner, "?") == "req" || strings.HasPrefix(owner, "request") {
			return m
		}
		return ""
	})
	if !servesCallRe.MatchString(whole) || !servesListRe.MatchString(whole) || !toolReplyRe.MatchString(whole) ||
		sdkServerRe[f.Language].MatchString(whole) || requestAuthRe.MatchString(names.String()) || credentialHeaderRe.MatchString(whole) ||
		fetchMetadataRe.MatchString(whole) ||
		hostCheckRe.MatchString(origin) {
		return nil
	}
	return []finding.Finding{newFinding(r.Meta(), f, strings.Count(code[:loc[0]], "\n")+1, finding.Medium, "", handWrittenMessage)}
}
