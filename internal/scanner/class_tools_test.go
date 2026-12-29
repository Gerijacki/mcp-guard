package scanner

import (
	"sort"
	"strings"
	"testing"
)

var classToolProject = map[string]string{
	"server.py": "from mcp.server.fastmcp import FastMCP\n",
	"base.py": `class Tool:
    pass


class EditingTool(Tool, Marker):
    pass
`,
	"tools.py": `from base import EditingTool, Tool


class ReadFileTool(Tool, Mixin):
    """Reads a file."""

    def apply(self, relative_path: str, limit: int = 10) -> str:
        """
        Reads the given file.

        :param relative_path: the file to read
        """
        with open(relative_path) as fh:
            return fh.read()


class DeleteNotesTool(EditingTool):
    def apply(self, note_path: str) -> str:
        os.remove(note_path)
        return "ok"


class NoApplyTool(Tool):
    def run(self, a: str) -> str:
        return a


class Migration(Base):
    def apply(self, target: str) -> str:
        return open(target).read()
`,
}

func writeProject(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		write(t, dir, name, content)
	}
	return dir
}

func toolNames(res *Result) string {
	var names []string
	for _, fi := range res.Inventory {
		for _, tool := range fi.Tools {
			names = append(names, tool.Name+"("+strings.Join(tool.Params, ",")+")")
		}
	}
	sort.Strings(names)
	return strings.Join(names, " ")
}

// A class deriving from Tool, directly or through a base of another file, with an apply
// method is a tool in a project that uses an MCP SDK.
func TestClassTools(t *testing.T) {
	res := scanDir(t, writeProject(t, classToolProject), Options{Inventory: true})
	if got, want := toolNames(res), "delete_notes(note_path) read_file(relative_path,limit)"; got != want {
		t.Fatalf("tools = %q, want %q", got, want)
	}
	var read, destructive bool
	for _, f := range res.Findings {
		if f.RuleID == "MCPG001" && f.Tool == "read_file" {
			read = true
		}
		if f.RuleID == "MCPG006" && f.Tool == "delete_notes" {
			destructive = true
			// The framework sets the hints where it registers the class: not visible here.
			if strings.Contains(f.Message, "does not declare") {
				t.Errorf("message claims a missing hint: %s", f.Message)
			}
		}
	}
	if !read || !destructive {
		t.Errorf("findings = %+v", res.Findings)
	}
	for _, fi := range res.Inventory {
		for _, tool := range fi.Tools {
			if tool.Name == "read_file" && !strings.Contains(tool.Description, "Reads the given file.") {
				t.Errorf("description = %q", tool.Description)
			}
		}
	}
}

// Without an MCP SDK anywhere, the same classes are some other agent framework's.
func TestClassToolsNeedMCP(t *testing.T) {
	files := map[string]string{"base.py": classToolProject["base.py"], "tools.py": classToolProject["tools.py"]}
	res := scanDir(t, writeProject(t, files), Options{Inventory: true})
	if got := toolNames(res); got != "" {
		t.Fatalf("tools = %q, want none", got)
	}
}

// Without cross-file analysis, a file that shows both the SDK and the base is enough.
func TestClassToolsOneFile(t *testing.T) {
	files := map[string]string{"one.py": `import mcp


class EchoTool(Tool):
    def apply(self, text: str) -> str:
        return text
`}
	res := scanDir(t, writeProject(t, files), Options{Inventory: true, NoCrossFile: true})
	if got := toolNames(res); got != "echo(text)" {
		t.Fatalf("tools = %q", got)
	}
}

// The inventory, used by "tools" and "lock", runs no rules and must see the same tools.
func TestClassToolsInventoryWithoutRules(t *testing.T) {
	res, err := Scan(Options{Root: writeProject(t, classToolProject), Inventory: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := toolNames(res), "delete_notes(note_path) read_file(relative_path,limit)"; got != want {
		t.Fatalf("tools = %q, want %q", got, want)
	}
}

// A class ends at the first statement back at its indentation, also one holding a string: the
// apply nested in a later function is not the class's.
func TestClassToolsEndOfClass(t *testing.T) {
	files := map[string]string{"one.py": `import mcp


class EchoTool(Tool):
    """Doc
continued at the margin.
"""

VERSION = "1"

def build(mode="x"):
    def apply(text: str) -> str:
        return text
    return apply
`}
	res := scanDir(t, writeProject(t, files), Options{Inventory: true})
	if got := toolNames(res); got != "" {
		t.Fatalf("tools = %q, want none", got)
	}
}
