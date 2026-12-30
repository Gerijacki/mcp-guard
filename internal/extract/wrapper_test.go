package extract

import (
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A project may register every tool through its own function, to add logging or error
// handling. The calls to that function are the registrations.
func TestRegistrationWrapper(t *testing.T) {
	for name, wrapper := range map[string]string{
		"arrow": `const tool = (
  name: string,
  title: string,
  description: string,
  paramsSchema: Shape,
  cb: (args: any) => Promise<string>,
) => {
  server.registerTool(name, { title, description, inputSchema: paramsSchema }, (args: any) => wrap(name, cb)(args));
};
`,
		"function": `function tool(name: string, title: string, description: string, paramsSchema: Shape, cb: Handler) {
  server.tool(name, description, paramsSchema, cb);
}
`,
	} {
		src := wrapper + `
tool(
  "read_log",
  "Read Log",
  "Read one log file.",
  { path: z.string() },
  async ({ path }) => readFileSync(path, "utf8"),
);
`
		f := source.NewFile("a.ts", source.TypeScript, src)
		Extract(f)
		if len(f.Tools) != 1 {
			t.Fatalf("%s: got %d tools, want 1", name, len(f.Tools))
		}
		tool := f.Tools[0]
		if tool.Name != "read_log" || tool.Description != "Read one log file." {
			t.Errorf("%s: name %q, description %q", name, tool.Name, tool.Description)
		}
		if len(tool.Params) != 1 || tool.Params[0] != "path" {
			t.Errorf("%s: params %v", name, tool.Params)
		}
		bodyContains(t, f, tool, "readFileSync(path")
	}
}

// A function that registers a fixed name, or uses its parameter for something else, does not
// turn its callers into tools.
func TestNotARegistrationWrapper(t *testing.T) {
	for _, src := range []string{
		`const setup = (server: Server, label: string) => { server.registerTool("fixed", {}, async () => label); };
setup("a", "b");`,
		`const log = (name: string, cb: () => void) => { emitter.on(name, cb); };
log("start", () => {});`,
	} {
		f := source.NewFile("a.ts", source.TypeScript, src)
		Extract(f)
		for _, tool := range f.Tools {
			if tool.Name != "fixed" {
				t.Errorf("unexpected tool %q in %q", tool.Name, src)
			}
		}
	}
}
