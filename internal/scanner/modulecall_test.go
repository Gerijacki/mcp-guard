package scanner

import "testing"

// A helper called through its module, handlers.run(x), or imported from a file that only
// re-exports it, is followed like one imported by name.
func TestModuleQualifiedCalls(t *testing.T) {
	tsTool := func(imp, call string) string {
		return imp + "\nserver.tool(\"log\", \"Show the log\", {}, async (args) => { await " + call + "(args.ref); });\n"
	}
	const tsHelper = "import { exec } from \"child_process\";\nexport async function runLog(ref) {\n  exec(`git log ${ref}`);\n}\n"
	pyTool := func(imp, call string) string {
		return "from mcp.server.fastmcp import FastMCP\n" + imp + "\nmcp = FastMCP(\"x\")\n\n\n@mcp.tool()\ndef log(ref: str):\n    \"\"\"Show the log.\"\"\"\n    " + call + "(ref)\n"
	}
	const pyHelper = "import os\n\n\ndef run_log(ref):\n    os.system(f\"git log {ref}\")\n"

	for name, c := range map[string]struct {
		files map[string]string
		found bool
	}{
		"ts namespace": {map[string]string{"server.ts": tsTool(`import * as git from "./git.js";`, "git.runLog"), "git.ts": tsHelper}, true},
		"ts namespace through an index": {map[string]string{
			"server.ts":         tsTool(`import * as handlers from "./handlers/index.js";`, "handlers.runLog"),
			"handlers/index.ts": "export * from \"./git-handlers.js\";\n", "handlers/git-handlers.ts": tsHelper}, true},
		"ts name through an index": {map[string]string{
			"server.ts":         tsTool(`import { runLog } from "./handlers/index.js";`, "runLog"),
			"handlers/index.ts": "export { runLog } from \"./git-handlers.js\";\n", "handlers/git-handlers.ts": tsHelper}, true},
		"ts namespace of a package":      {map[string]string{"server.ts": tsTool(`import * as git from "simple-git";`, "git.runLog"), "git.ts": tsHelper}, false},
		"ts object that is not a module": {map[string]string{"server.ts": tsTool(`const git = makeClient();`, "git.runLog"), "git.ts": tsHelper}, false},
		"ts index that does not export the file": {map[string]string{
			"server.ts":         tsTool(`import * as handlers from "./handlers/index.js";`, "handlers.runLog"),
			"handlers/index.ts": "export * from \"./other.js\";\n", "handlers/other.ts": "export const x = 1;\n", "handlers/git-handlers.ts": tsHelper}, false},
		"py module":               {map[string]string{"server.py": pyTool("import git_ops", "git_ops.run_log"), "git_ops.py": pyHelper}, true},
		"py module under a name":  {map[string]string{"server.py": pyTool("import git_ops as ops", "ops.run_log"), "git_ops.py": pyHelper}, true},
		"py submodule of package": {map[string]string{"pkg/server.py": pyTool("from . import git_ops", "git_ops.run_log"), "pkg/git_ops.py": pyHelper}, true},
		"py imported object":      {map[string]string{"server.py": pyTool("from clients import git_ops", "git_ops.run_log"), "clients.py": "git_ops = make()\n", "git_ops.py": pyHelper}, false},
		"py object of a library":  {map[string]string{"server.py": pyTool("import requests", "requests.run_log"), "git_ops.py": pyHelper}, false},
		"py local variable":       {map[string]string{"server.py": pyTool("git_ops = make()", "git_ops.run_log"), "git_ops.py": pyHelper}, false},
	} {
		res := scanDir(t, writeProject(t, c.files), Options{})
		found := false
		for _, f := range res.Findings {
			found = found || f.RuleID == "MCPG004"
		}
		if found != c.found {
			t.Errorf("%s: found = %v, want %v", name, found, c.found)
		}
	}
}
