package extract

import (
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// FastMCP's x.tool also takes the function as its first argument, and projects often pass it
// through wrappers under another name first.
func TestPythonToolRegisteredByCall(t *testing.T) {
	src := `from fastmcp import FastMCP


class Server(FastMCP):
    def setup_tools(self):
        async def find(ctx: Context, query: str) -> str:
            """Find entries."""
            return query

        async def store(information: str) -> str:
            return information

        find_foo = find
        if self.filters:
            find_foo = wrap_filters(find_foo, self.filters)

        self.tool(
            find_foo,
            name="memory-find",
            description="Look something up",
        )
        self.tool(store)
        self.tool(unknown, name="elsewhere")
        self.tool("a-name")
`
	f := source.NewFile("server.py", source.Python, src)
	Extract(f)
	got := map[string]source.Tool{}
	for _, tool := range f.Tools {
		got[tool.Name] = tool
	}
	find, store := got["memory-find"], got["store"]
	if len(f.Tools) != 2 || find.Name == "" || store.Name == "" {
		t.Fatalf("tools = %+v", f.Tools)
	}
	if find.Description != "Look something up" || len(find.Params) != 1 || find.Params[0] != "query" || find.BodyTo <= find.BodyFrom {
		t.Errorf("memory-find = %+v", find)
	}
}
