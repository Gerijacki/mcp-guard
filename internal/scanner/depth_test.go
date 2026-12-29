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
