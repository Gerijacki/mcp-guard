package scanner

import (
	"strings"
	"testing"
)

var moduleToolProject = map[string]string{
	"src/server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
`,
	// The logic function is named after the schema, as in typed handler factories.
	"src/tools/read_report.ts": `import * as z from "zod";

const readSchema = z.object({
  reportPath: z.string().describe("Path of the report"),
});

export async function readLogic(params: Params, context: Context): Promise<string> {
  return fs.readFileSync(params.reportPath, "utf8");
}

export const schema = readSchema.shape;

export const handler = createTypedToolWithContext(readSchema, readLogic, () => ({
  executor: getExecutor(),
}));
`,
	// The logic is an option of the factory.
	"src/tools/run_build.ts": `async function buildLogic({ scheme }: Params, executor: Executor) {
  execSync("build " + scheme);
}

export const schema = shapeOf(buildSchema);

export const handler = createSessionAwareTool<Params>({
  internalSchema: buildSchema,
  logicFunction: buildLogic,
  getExecutor: getDefaultExecutor,
});
`,
	// Only one of the two exports, and both of them outside a tools folder.
	"src/tools/helpers.ts": `export const schema = z.object({});
`,
	"src/api/lambda.ts": `export const schema = z.object({ id: z.string() });
export const handler = async (event) => fs.readFileSync(event.id);
`,
}

// A module of a tools folder that exports schema and handler is a tool in a project that uses
// an MCP SDK, and what is analyzed is the function the handler wraps.
func TestModuleTools(t *testing.T) {
	res := scanDir(t, writeProject(t, moduleToolProject), Options{Inventory: true})
	if got, want := toolNames(res), "read_report(params) run_build(scheme)"; got != want {
		t.Fatalf("tools = %q, want %q", got, want)
	}
	found := map[string]bool{}
	for _, f := range res.Findings {
		found[f.RuleID+" "+f.Tool] = true
	}
	if !found["MCPG001 read_report"] || !found["MCPG004 run_build"] || found["MCPG007 read_report"] {
		t.Errorf("findings = %+v", res.Findings)
	}
	for _, fi := range res.Inventory {
		for _, tool := range fi.Tools {
			if tool.Name == "read_report" && strings.Join(tool.ParamDescriptions, "") != "Path of the report" {
				t.Errorf("param descriptions = %q", tool.ParamDescriptions)
			}
		}
	}
}

func TestModuleToolsNeedMCP(t *testing.T) {
	files := map[string]string{}
	for name, content := range moduleToolProject {
		if name != "src/server.ts" {
			files[name] = content
		}
	}
	res := scanDir(t, writeProject(t, files), Options{Inventory: true})
	if got := toolNames(res); got != "" {
		t.Fatalf("tools = %q, want none", got)
	}
}
