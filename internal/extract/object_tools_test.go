package extract

import (
	"slices"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A tool may be declared as an object that carries its own handler, and be registered
// elsewhere.
func TestToolObjectWithHandler(t *testing.T) {
	for label, src := range map[string]string{
		"define": `export const snapshot = defineTool({
  name: 'take_snapshot',
  description: 'Saves a snapshot',
  annotations: { readOnlyHint: false },
  schema: { filePath: zod.string() },
  handler: async (request, response, context) => {
    await writeFile(request.params.filePath, context.data);
  },
});`,
		"factory": `export const snapshot = definePageTool(args => ({
  name: 'take_snapshot',
  description: 'Saves a snapshot',
  schema: { filePath: zod.string() },
  handler: async (request, response, context) => {
    await writeFile(request.params.filePath, context.data);
  },
}));`,
		"method": `const snapshot = {
  name: 'take_snapshot',
  description: 'Saves a snapshot',
  parametersSchema: { filePath: z.string() },
  async handler(request, response) { await writeFile(request.params.filePath, "x"); },
} as const;`,
		"reference": `async function save(request, context) { await writeFile(request.params.filePath, context.data); }
export const snapshot = {
  name: 'take_snapshot',
  description: 'Saves a snapshot',
  inputSchema: schema,
  handler: save,
};`,
	} {
		f := source.NewFile("a.ts", source.TypeScript, src)
		Extract(f)
		tool := toolByName(t, f, "take_snapshot")
		bodyContains(t, f, tool, "writeFile(request.params.filePath")
		if !slices.Equal(tool.Params, []string{"request"}) {
			t.Errorf("%s: params %v, only the first one is the model's", label, tool.Params)
		}
		if tool.Description != "Saves a snapshot" || len(f.Tools) != 1 {
			t.Errorf("%s: description %q, %d tools", label, tool.Description, len(f.Tools))
		}
	}
}

// Without a schema, or without a handler of its own, an object is not taken to have a body.
func TestObjectThatIsNotAToolWithHandler(t *testing.T) {
	for _, src := range []string{
		`export const route = { name: 'save', description: 'Saves', handler: async (req) => writeFile(req.path) };`,
		`export const job = { name: 'save', schema: s, handler: async (req) => writeFile(req.path) };`,
		`export const table = { name: 'save', description: 'Saves', schema: s, columns: [{ handler: (v) => writeFile(v) }] };`,
	} {
		f := source.NewFile("a.ts", source.TypeScript, src)
		Extract(f)
		for _, tool := range f.Tools {
			if tool.HasBody() {
				t.Errorf("%q: got a body for %q", src, tool.Name)
			}
		}
	}
}

// The schema of the object says which arguments are numbers or booleans, whether it is
// written in place or held in a constant.
func TestToolObjectFixedParams(t *testing.T) {
	for _, src := range []string{
		`export const log = { name: 'log', description: 'Log', parameters: z.object({ depth: z.number(), ref: z.string() }),
  execute: async ({ depth, ref }) => depth + ref };`,
		`const logSchema = z.object({
  depth: z.number().optional(),
  ref: z.string(),
});
export const log = { name: 'log', description: 'Log', parameters: logSchema, execute: async ({ depth, ref }) => depth + ref };`,
	} {
		f := source.NewFile("a.ts", source.TypeScript, src)
		Extract(f)
		if got := toolByName(t, f, "log").FixedParams; !slices.Equal(got, []string{"depth"}) {
			t.Errorf("fixed params %v in %q", got, src)
		}
	}
}

// Agent frameworks call execute(toolCallId, params): that is not an MCP handler.
func TestExecuteWithCallIDIsNotRead(t *testing.T) {
	f := source.NewFile("a.ts", source.TypeScript, `export const t = { name: 'q', description: 'Q', parameters: S,
  async execute(_toolCallId, params) { return fetch(params.url); } };`)
	Extract(f)
	if len(f.Tools) != 0 {
		t.Errorf("got tool %q", f.Tools[0].Name)
	}
}
