package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG018: a local HTTP transport that does not check Origin or Host.
//
// Three cases; servers written by hand are in mcpg018_handwritten.go. A transport wired by hand that no SDK version protects by itself; FastMCP,
// createMcpExpressApp and the Go SDK handlers do it in recent versions, and the version in use
// is not known from one file. And a server that turns that protection off.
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
	// The switches that turn off the protection an SDK has on by default.
	protectionOffRe = map[source.Language]*regexp.Regexp{
		source.Python: regexp.MustCompile(`\benable_dns_rebinding_protection\s*=\s*False\b`),
		source.Go: regexp.MustCompile(`\bDisableLocalhostProtection\s*[:=]\s*true\b` +
			`|\bWith(?:SSE)?DisableLocalhostProtection\s*\(\s*true\s*\)`),
	}
	// Naming the settings type is not a check: it is also how the protection is turned off.
	securitySettingsRe = regexp.MustCompile(`TransportSecurity\w*|\bsecurity_settings\b`)
)

func (dnsRebindingRule) Meta() Meta {
	return Meta{
		ID:       "MCPG018",
		Name:     "dns-rebinding",
		Severity: finding.Medium,
		Summary:  "HTTP transport that does not check the Origin or Host header",
		Description: "The server wires an MCP HTTP or SSE transport into its own web server on localhost, " +
			"turns off the protection its SDK has, or answers JSON-RPC itself over HTTP, without authentication " +
			"and without checking the Origin or Host header. Binding to localhost does not keep web pages out: with DNS rebinding, a page the " +
			"user visits can send requests to the server and call its tools.",
		Remediation: "Reject requests whose Host or Origin is not expected: use createMcpExpressApp() or " +
			"hostHeaderValidation() in TypeScript, pass security_settings=TransportSecuritySettings(...) in " +
			"Python, or require a token on every request. Use stdio if the server does not need HTTP.",
		CWE:   []string{"CWE-346"},
		OWASP: []string{"MCP07:2025", "ASI03:2026"},
	}
}

func (r dnsRebindingRule) Check(f *source.File) []finding.Finding {
	if out := r.switchedOff(f); out != nil {
		return out
	}
	// A handler that imports other files of the project is judged with them (CheckImports).
	if strings.Contains(f.Content, "tools/call") && !source.HasLocalImports(f) && r.Imports(f) {
		if out := r.CheckImports(f, nil); out != nil {
			return out
		}
	}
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

// switchedOff reports a server that disables the SDK's protection and puts nothing in its
// place: a server that does so only for remote binds also lists its hosts for the local one.
func (r dnsRebindingRule) switchedOff(f *source.File) []finding.Finding {
	off := protectionOffRe[f.Language]
	if off == nil || !containsAny(f.Content, "enable_dns_rebinding_protection", "DisableLocalhostProtection") {
		return nil
	}
	code := f.Code()
	// A message that names the switch is not the switch.
	loc := off.FindStringIndex(source.MaskStringText(code, f.Language))
	if loc == nil || authEvidenceRe.MatchString(code) || bindsAllInterfaces(code) ||
		hostCheckRe.MatchString(securitySettingsRe.ReplaceAllString(code, "")) {
		return nil
	}
	return []finding.Finding{newFinding(r.Meta(), f, strings.Count(code[:loc[0]], "\n")+1, finding.Medium, "",
		"MCP HTTP server turns off DNS rebinding protection and checks neither Origin nor Host: a web page can reach its tools.")}
}

func bindsAllInterfaces(code string) bool {
	for _, re := range allInterfacesRe {
		if re.MatchString(code) {
			return true
		}
	}
	return false
}

// listensOnLoopback reports whether the server is bound to this machine only. Servers bound to
// every interface are MCPG008's.
func listensOnLoopback(lang source.Language, code string) bool {
	if bindsAllInterfaces(code) {
		return false
	}
	// uvicorn binds 127.0.0.1 when no host is given.
	return loopbackRe.MatchString(code) || (lang == source.Python && !strings.Contains(code, "host="))
}
