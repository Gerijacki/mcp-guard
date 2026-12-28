package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG018: a hand-wired HTTP transport on loopback that does not check Origin or Host.
//
// Only transports that no SDK version protects by itself are reported. FastMCP,
// createMcpExpressApp and the Go SDK handlers do it in recent versions, and the version in use
// is not known from one file.
type dnsRebindingRule struct{}

var (
	rawTransportRe = map[source.Language]*regexp.Regexp{
		source.TypeScript: regexp.MustCompile(`\bnew\s+(?:StreamableHTTPServerTransport|SSEServerTransport|NodeStreamableHTTPServerTransport)\s*\(`),
		source.Python:     regexp.MustCompile(`\b(?:StreamableHTTPSessionManager|SseServerTransport)\s*\(`),
	}
	listenRe = map[source.Language]*regexp.Regexp{
		source.TypeScript: regexp.MustCompile(`\.listen\s*\(|\bserve\s*\(\s*\{`),
		source.Python:     regexp.MustCompile(`\b(?:uvicorn|hypercorn)\.(?:run|Config)\s*\(`),
	}
	loopbackRe = regexp.MustCompile(`["'\x60](?:127\.0\.0\.1|localhost|::1)["'\x60]`)
	// Anything that looks at where a request comes from, or an SDK switch that does.
	hostCheckRe = regexp.MustCompile(`(?i)enableDnsRebindingProtection|allowed_?(?:hosts|origins)|TransportSecurity|security_settings|createMcpExpressApp|TrustedHost` +
		`|\w*(?:host|origin)\w*(?:valid|allow|check|verif|guard)\w*|\w*(?:valid|allow|check|verif)\w*(?:host|origin)\w*` +
		`|headers\s*(?:\.\s*|\[\s*["']|\.get\s*\(\s*["'])(?:origin|host)\b|\.(?:get|header)\s*\(\s*["'](?:origin|host)["']` +
		`|\{[^{}\n]*\b(?:origin|host)\b[^{}\n]*\}\s*=\s*[\w.]*headers\b|\.hostname\b`)
	rebindingOffRe = regexp.MustCompile(`enableDnsRebindingProtection\s*:\s*false`)
)

func (dnsRebindingRule) Meta() Meta {
	return Meta{
		ID:       "MCPG018",
		Name:     "dns-rebinding",
		Severity: finding.Medium,
		Summary:  "Local HTTP transport that does not check the Origin or Host header",
		Description: "The server wires an MCP HTTP or SSE transport into its own web server on localhost, " +
			"without authentication and without checking the Origin or Host header. Binding to localhost " +
			"does not keep web pages out: with DNS rebinding, a page the user visits can send requests to " +
			"the server and call its tools.",
		Remediation: "Reject requests whose Host or Origin is not expected: use createMcpExpressApp() or " +
			"hostHeaderValidation() in TypeScript, pass security_settings=TransportSecuritySettings(...) in " +
			"Python, or require a token on every request. Use stdio if the server does not need HTTP.",
		CWE:   []string{"CWE-346"},
		OWASP: []string{"MCP07:2025", "ASI03:2026"},
	}
}

func (r dnsRebindingRule) Check(f *source.File) []finding.Finding {
	transport := rawTransportRe[f.Language]
	if transport == nil || !containsAny(f.Content, "Transport", "StreamableHTTPSessionManager") || !transport.MatchString(f.Content) {
		return nil
	}
	code := f.Code() // comments blanked: "// TODO: check the Origin" is not a check
	if !listenRe[f.Language].MatchString(code) || authEvidenceRe.MatchString(code) ||
		hostCheckRe.MatchString(rebindingOffRe.ReplaceAllString(code, "")) || !listensOnLoopback(f.Language, code) {
		return nil
	}
	for i, line := range strings.Split(code, "\n") {
		if transport.MatchString(line) {
			return []finding.Finding{newFinding(r.Meta(), f, i+1, finding.Medium, "",
				"MCP HTTP/SSE server on localhost does not check the Origin or Host header: a web page can reach its tools through DNS rebinding.")}
		}
	}
	return nil
}

// listensOnLoopback reports whether the server is bound to this machine only. Servers bound to
// every interface are MCPG008's.
func listensOnLoopback(lang source.Language, code string) bool {
	for _, re := range allInterfacesRe {
		if re.MatchString(code) {
			return false
		}
	}
	// uvicorn binds 127.0.0.1 when no host is given.
	return loopbackRe.MatchString(code) || (lang == source.Python && !strings.Contains(code, "host="))
}
