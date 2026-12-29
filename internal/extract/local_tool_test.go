package extract

import (
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A project's own @tool registry lives in another module: the file that uses it does not
// mention MCP.
func TestBareToolImportedFromOwnModule(t *testing.T) {
	body := "\n\n@tool\ndef run(code: str) -> str:\n    return code\n"
	for imports, want := range map[string]int{
		"from .rpc import tool":                           1,
		"from ..core.registry import resource, tool":      1,
		"from .rpc import (\n    resource,\n    tool,\n)": 1,
		"from .rpc import toolbox":                        0,
		"from langchain_core.tools import tool":           0,
		"import os":                                       0,
	} {
		f := source.NewFile("a.py", source.Python, imports+body)
		Extract(f)
		if len(f.Tools) != want {
			t.Errorf("%q: got %d tools, want %d", imports, len(f.Tools), want)
		}
	}
}
