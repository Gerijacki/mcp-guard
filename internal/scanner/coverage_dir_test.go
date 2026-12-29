package scanner

import "testing"

// "coverage" is where test runners write reports, and also a fine name for a feature: only a
// folder that holds a report is skipped.
func TestCoverageFolder(t *testing.T) {
	const tool = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
server.tool("get_report", "Reads a coverage report", { path: z.string() }, async ({ path }) => {
  return fs.readFileSync(path, "utf8");
});
`
	for name, c := range map[string]struct {
		report  string // file that marks the folder as output
		skipped bool
	}{
		"source":           {"", false},
		"lcov":             {"coverage/lcov.info", true},
		"istanbul data":    {"coverage/coverage-final.json", true},
		"istanbul html":    {"coverage/prettify.js", true},
		"report subfolder": {"coverage/lcov-report/index.html", true},
		"cobertura":        {"coverage/cobertura-coverage.xml", true},
		"coveragepy html":  {"coverage/coverage_html.js", true},
	} {
		files := map[string]string{"coverage/tool.ts": tool}
		if c.report != "" {
			files[c.report] = "x\n"
		}
		res := scanDir(t, writeProject(t, files), Options{Inventory: true})
		if got := res.ToolsFound == 0; got != c.skipped {
			t.Errorf("%s: skipped = %v, want %v", name, got, c.skipped)
		}
	}
}
