package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/rules"
)

func coverageScan(t *testing.T, files map[string]string) *Result {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestScriptsWithoutExtensionAreScanned(t *testing.T) {
	res := coverageScan(t, map[string]string{
		"server":  "#!/usr/bin/env python3\nimport os\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n\n@mcp.tool()\ndef run(cmd: str) -> str:\n    os.system(cmd)\n    return ''\n",
		"LICENSE": "text\n",
	})
	if len(res.Findings) == 0 || res.Findings[0].RuleID != "MCPG004" {
		t.Errorf("findings = %v", res.Findings)
	}
}

func TestUnsupportedLanguageIsReported(t *testing.T) {
	res := coverageScan(t, map[string]string{
		"Server.php": "<?php\nuse Laravel\\Mcp\\Server\\Tool;\n",
		"index.php":  "<?php\necho 1;\n",
		"lib.rs":     "use rmcp::tool;\n",
	})
	got := strings.Join(res.Warnings, "\n")
	for _, want := range []string{"PHP is not supported: 1 file(s)", "Rust is not supported: 1 file(s)"} {
		if !strings.Contains(got, want) {
			t.Errorf("warnings = %q, want %q", got, want)
		}
	}
}

// A handler registered in another file, calling into an imported package.
func TestGoHandlerAndImportedPackage(t *testing.T) {
	files := map[string]string{
		"internal/tools/query.go": "package tools\n\nimport (\n\t\"context\"\n\n\t\"example.com/x/internal/database\"\n\t\"github.com/mark3labs/mcp-go/mcp\"\n)\n\ntype Q struct{ db *database.DB }\n\nfunc (q *Q) Describe(_ context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {\n\tname := mcp.ParseString(request, \"table\", \"\")\n\treturn q.db.Schema(name)\n}\n",
		"internal/database/db.go": "package database\n\nimport \"fmt\"\n\nfunc (d *DB) Schema(table string) (any, error) {\n\tquery := fmt.Sprintf(\"PRAGMA table_info(%s)\", table)\n\treturn d.conn.Query(query)\n}\n",
	}
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "MCPG005" {
		t.Errorf("findings = %v", res.Findings)
	}
}
