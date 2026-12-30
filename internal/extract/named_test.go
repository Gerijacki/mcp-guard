package extract

import (
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// The reference servers keep the name and the configuration of a tool in constants.
func TestRegistrationByConstant(t *testing.T) {
	src := `const name = "echo";
const config = {
  description: "Echoes the input",
  inputSchema: { message: z.string() },
  annotations: { readOnlyHint: true },
};
export const registerEchoTool = (server: McpServer) => {
  server.registerTool(name, config, async ({ message }) => readFileSync(message));
};
`
	f := source.NewFile("echo.ts", source.TypeScript, src)
	Extract(f)
	tool := toolByName(t, f, "echo")
	if tool.Description != "Echoes the input" || tool.Annotations["readonlyhint"] != "true" {
		t.Errorf("description %q, annotations %v", tool.Description, tool.Annotations)
	}
	bodyContains(t, f, tool, "readFileSync(message)")
}

// A constant defined in another module still marks a registration: it gives the tool its name.
func TestRegistrationByImportedConstant(t *testing.T) {
	src := `import { RESOLVE_TOOL } from "./names.js";
server.registerTool(RESOLVE_TOOL, { description: "Resolves" }, async ({ query }) => fetch(query));
`
	f := source.NewFile("a.ts", source.TypeScript, src)
	Extract(f)
	bodyContains(t, f, toolByName(t, f, "RESOLVE_TOOL"), "fetch(query)")
}

// A name that is a parameter is not a constant, whatever else the file calls the same.
func TestVariableNameIsNotAConstant(t *testing.T) {
	for _, src := range []string{
		`const name = "my-server";
const register = (name: string, cb: Handler) => { server.registerTool(name, {}, async () => 1); };`,
		`const name = "my-server";
function register(server: McpServer, name: string) { server.registerTool(name, {}, async () => 1); }`,
		`const name = "my-server";
for (const { name, handler } of tools) server.registerTool(name, {}, handler);`,
		`server.registerTool(toolName, {}, handler);`,
		`map.tool(KEY, value);`,
	} {
		f := source.NewFile("a.ts", source.TypeScript, src)
		Extract(f)
		if len(f.Tools) != 0 {
			t.Errorf("%q: got tool %q", src, f.Tools[0].Name)
		}
	}
}
