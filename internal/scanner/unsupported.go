package scanner

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// A server written in a language the extractors do not read would otherwise scan as clean.
// Files of these languages are only checked for the use of an MCP SDK, to say so.
var unsupportedSDKs = map[string]struct {
	language string
	sdk      *regexp.Regexp
}{
	".php":   {"PHP", regexp.MustCompile(`\bLaravel\\Mcp\\|\bPhpMcp\\|\bMcp\\Server\b`)},
	".java":  {"Java", regexp.MustCompile(`\bimport\s+(?:static\s+)?(?:io\.modelcontextprotocol\.|org\.springframework\.ai\.mcp\.)`)},
	".kt":    {"Kotlin", regexp.MustCompile(`\bimport\s+(?:io\.modelcontextprotocol\.|org\.springframework\.ai\.mcp\.)`)},
	".cs":    {"C#", regexp.MustCompile(`\busing\s+ModelContextProtocol\b`)},
	".rs":    {"Rust", regexp.MustCompile(`\buse\s+rmcp\b|\brmcp::`)},
	".rb":    {"Ruby", regexp.MustCompile(`\bMCP::(?:Server|Tool)\b`)},
	".swift": {"Swift", regexp.MustCompile(`(?m)^\s*import\s+MCP\b`)},
}

// unsupportedLanguage returns the language of p if it is one that is not analyzed and the file
// uses an MCP SDK, or "".
func unsupportedLanguage(p string, maxSize int64) string {
	u, ok := unsupportedSDKs[strings.ToLower(filepath.Ext(p))]
	if !ok {
		return ""
	}
	fh, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxSize))
	if err != nil || !u.sdk.Match(b) {
		return ""
	}
	return u.language
}

// unsupportedWarnings turns the count of files per language into warnings, sorted.
func unsupportedWarnings(counts map[string]int) []string {
	var out []string
	for language, n := range counts {
		out = append(out, fmt.Sprintf("%s is not supported: %d file(s) using an MCP SDK were not analyzed, so this scan says nothing about their tools", language, n))
	}
	sort.Strings(out)
	return out
}
