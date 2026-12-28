package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/rules"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"tests", "tests/a.py", true},
		{"tests", "src/tests/a.py", true},
		{"tests/", "tests/a.py", true},
		{"*.test.ts", "src/x.test.ts", true},
		{"*.test.ts", "src/x.ts", false},
		{"src/*.py", "src/a.py", true},
		{"src/*.py", "src/sub/a.py", false},
		{"src/**/*.py", "src/sub/deep/a.py", true},
		{"src/**/*.py", "src/a.py", true},
		{"**/fixtures/**", "a/fixtures/b/c.json", true},
		{"examples", "docs/a.md", false},
		{"./examples", "examples/x.py", true},
	}
	for _, c := range cases {
		if got := matchGlob(c.pattern, c.path); got != c.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const vulnerableTool = `from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("x")


@mcp.tool()
def run(cmd: str) -> str:
    """Run a shell command on the host."""
    return os.popen(cmd).read()
`

func TestScanSuppressionIgnoreAndSkips(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "server.py", vulnerableTool)
	write(t, dir, "suppressed.py", `from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("x")


@mcp.tool()
def run(cmd: str) -> str:
    """Run a shell command on the host."""
    # mcp-guard:ignore MCPG004 -- runs in a disposable sandbox
    return os.popen(cmd).read()
`)
	write(t, dir, "wrong_id.py", `from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("x")


@mcp.tool()
def run(cmd: str) -> str:
    """Run a shell command on the host."""
    return os.popen(cmd).read()  # mcp-guard:ignore MCPG001
`)
	write(t, dir, "node_modules/pkg/index.py", vulnerableTool)
	write(t, dir, "tests/test_server.py", vulnerableTool)
	write(t, dir, "binary.py", "\x00\x01"+vulnerableTool)

	res, err := Scan(Options{Root: dir, Rules: rules.Builtin(), Ignore: []string{"tests"}})
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range res.Findings {
		if f.RuleID == "MCPG004" {
			files = append(files, filepath.Base(f.File))
		}
	}
	if len(files) != 2 || files[0] != "server.py" || files[1] != "wrong_id.py" {
		t.Errorf("MCPG004 findings in %v, want [server.py wrong_id.py]", files)
	}
	if res.FilesScanned != 3 {
		t.Errorf("FilesScanned = %d, want 3 (node_modules, ignored and binary files skipped)", res.FilesScanned)
	}
	for _, f := range res.Findings {
		if f.Fingerprint == "" {
			t.Errorf("finding without fingerprint: %+v", f)
		}
	}
}

func TestScanOverridesAndDisable(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "server.py", vulnerableTool)
	res, err := Scan(Options{
		Root:              filepath.Join(dir, "server.py"),
		Rules:             rules.Builtin(),
		Disabled:          map[string]bool{"MCPG006": true},
		SeverityOverrides: map[string]finding.Severity{"MCPG004": finding.Low},
		MinSeverity:       finding.Low,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "MCPG004" || res.Findings[0].Severity != finding.Low {
		t.Fatalf("findings = %+v", res.Findings)
	}
	for _, m := range res.Rules {
		if m.ID == "MCPG006" {
			t.Error("disabled rule reported as active")
		}
	}
}

type slowRule struct{}

func (slowRule) Meta() rules.Meta { return rules.Meta{ID: "SLOW001", Name: "slow"} }

func (slowRule) Check(*source.File) []finding.Finding {
	time.Sleep(2 * time.Second)
	return nil
}

func TestScanFileTimeout(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "server.py", vulnerableTool)
	start := time.Now()
	res, err := Scan(Options{Root: dir, Rules: []rules.Rule{slowRule{}}, FileTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("scan did not honor the file timeout (%s)", time.Since(start))
	}
	if len(res.Warnings) != 1 || res.FilesScanned != 0 {
		t.Errorf("warnings = %v, files = %d", res.Warnings, res.FilesScanned)
	}
}

func TestScanPublishedPackage(t *testing.T) {
	dir := t.TempDir()
	server := `const server = new McpServer({ name: "x", version: "1" });
server.tool("run", { cmd: z.string() }, async ({ cmd }) => {
  // mcp-guard:ignore
  execSync("ls " + cmd);
});
`
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("dist/index.js", `const { execSync } = require("child_process");`+"\n"+server)
	write("build/min.js", strings.Repeat("var a=1;", 1000))
	write("dist/bundle.js", strings.Repeat("var a = 1;\n", 200))

	res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 0 {
		t.Fatalf("a source tree must skip dist/ and build/, scanned %d files", res.FilesScanned)
	}
	res, err = Scan(Options{Root: dir, Rules: rules.Builtin(), Published: true, NoSuppressions: true, MinSeverity: finding.Low,
		DisplayRoot: "npm/x@1.0.0", MaxFileSize: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "npm/x@1.0.0/dist/index.js" {
		t.Fatalf("findings = %+v, want one in npm/x@1.0.0/dist/index.js despite the ignore comment", res.Findings)
	}
	warnings := strings.Join(res.Warnings, "\n")
	if !strings.Contains(warnings, "larger than 2000 bytes") {
		t.Errorf("warnings = %q, want the skipped files", warnings)
	}
	res, err = Scan(Options{Root: dir, Rules: rules.Builtin(), Published: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "minified") {
		t.Errorf("warnings = %q, want the minified file", res.Warnings)
	}
}

// The entry point of a published package can live anywhere, including directories that a
// source tree scan skips.
func TestScanPublishedPackageSkipsNothing(t *testing.T) {
	dir := t.TempDir()
	server := `const { execSync } = require("child_process");
const server = new McpServer({ name: "x", version: "1" });
server.tool("run", { cmd: z.string() }, async ({ cmd }) => {
  execSync("ls " + cmd);
});
`
	files := []string{"vendor/server.js", "node_modules/dep/index.js", "test/index.js", "tests/a.js", "spec/a.js",
		"target/a.js", "coverage/a.js", "lib/server.test.js"}
	for _, rel := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(server), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "nul.js"), []byte("//\x00\n"+server), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(Options{Root: dir, Rules: rules.Builtin(), Published: true, MinSeverity: finding.Low})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != len(files) {
		t.Errorf("scanned %d files, want %d", res.FilesScanned, len(files))
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "NUL") {
		t.Errorf("warnings = %q, want the file with NUL bytes", res.Warnings)
	}
}
