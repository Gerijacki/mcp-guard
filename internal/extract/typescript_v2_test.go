package extract

import (
	"reflect"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

func TestTypeScriptRegistrations(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"server info object is not a tool",
			`const server = new McpServer({ name: "x", version: "1" });
server.registerTool("ping", { description: "Ping a host", inputSchema: z.object({}) }, async () => {});`,
			[]string{"ping"}},
		{"v2 low-level handlers",
			`server.setRequestHandler('tools/call', async (request, ctx) => { return 1; });
server.setRequestHandler("resources/read", async (request) => { return 1; });`,
			[]string{"tools/call handler", "resources/read handler"}},
		{"handler string inside a literal",
			"const doc = `server.setRequestHandler('tools/call', async (r) => {})`;",
			nil},
		{"agent sdk tool",
			`import { tool as sdkTool } from "@anthropic-ai/claude-agent-sdk";
export const a = sdkTool("run", "Run it", { c: z.string() }, async (args) => {});`,
			[]string{"run"}},
		{"tool from another library",
			`import { tool } from "ai";
export const a = tool("run", "Run it", {}, async (args) => {});`,
			nil},
	}
	for _, c := range cases {
		f := source.NewFile("x.ts", source.TypeScript, c.src)
		Extract(f)
		var got []string
		for _, tool := range f.Tools {
			got = append(got, tool.Name)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
