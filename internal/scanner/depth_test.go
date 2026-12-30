package scanner

import "testing"

// The limit documented in ARCHITECTURE.md: three calls within a file, and two when each one
// goes into another file, because such a call counts double.
func TestHelperDepthLimit(t *testing.T) {
	const tool = `from mcp.server.fastmcp import FastMCP
mcp = FastMCP("deep")


@mcp.tool()
def run_it(command: str) -> str:
    """Runs the build."""
    return one(command)
`
	step := func(name, next string) string {
		return "def " + name + "(value):\n    return " + next + "(value)\n"
	}
	last := func(name string) string { return "def " + name + "(value):\n    os.system(value)\n" }
	for name, c := range map[string]struct {
		files map[string]string
		found bool
	}{
		"three in one file": {map[string]string{"server.py": tool + step("one", "two") + step("two", "three") + last("three")}, true},
		"four in one file":  {map[string]string{"server.py": tool + step("one", "two") + step("two", "three") + step("three", "four") + last("four")}, false},
		"two files":         {map[string]string{"server.py": "from first import one\n" + tool, "first.py": "from second import two\n" + step("one", "two"), "second.py": last("two")}, true},
		"three files": {map[string]string{"server.py": "from first import one\n" + tool, "first.py": "from second import two\n" + step("one", "two"),
			"second.py": "from third import three\n" + step("two", "three"), "third.py": last("three")}, false},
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

// A helper first reached through a long chain, where the limit stops the walk, is still
// followed further when a shorter chain reaches it, and is reported only once.
func TestHelperReachedByLongerAndShorterChain(t *testing.T) {
	const head = `from mcp.server.fastmcp import FastMCP
mcp = FastMCP("deep")
`
	tool := func(name, call string) string {
		return "\n@mcp.tool()\ndef " + name + "(command: str) -> str:\n    return " + call + "(command)\n"
	}
	step := func(name, next string) string {
		return "def " + name + "(value):\n    return " + next + "(value)\n"
	}
	last := func(name string) string { return "def " + name + "(value):\n    os.system(value)\n" }
	chain := step("outer", "inner") + step("inner", "shared")
	sink := step("shared", "run_shell") + last("run_shell")
	for name, files := range map[string]map[string]string{
		"one file, long chain first":  {"server.py": head + tool("a_long", "outer") + tool("b_short", "shared") + chain + sink},
		"one file, short chain first": {"server.py": head + tool("a_short", "shared") + tool("b_long", "outer") + chain + sink},
		"other file, long chain first": {
			"server.py": "from ext import shared\n" + head + tool("a_long", "outer") + tool("b_short", "shared") + chain,
			"ext.py":    sink,
		},
		"other file, short chain first": {
			"server.py": "from ext import shared\n" + head + tool("a_short", "shared") + tool("b_long", "outer") + chain,
			"ext.py":    sink,
		},
		"long chain in the helper's own file": {
			"server.py": "from ext import shared\n" + head + tool("direct", "shared"),
			"ext.py":    head + tool("local_long", "outer") + chain + sink,
		},
	} {
		res := scanDir(t, writeProject(t, files), Options{})
		n := 0
		for _, f := range res.Findings {
			if f.RuleID == "MCPG004" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d MCPG004 findings, want 1: %+v", name, n, res.Findings)
		}
	}
}
