package scanner

import (
	"reflect"
	"testing"
)

// self._api().run(x) is followed into the class that _api says it returns, also when the method
// is declared by a base of another file; a bare call in it means the imported function, not a
// method of the same name.
var factoryProject = map[string]string{
	"server.py": "from mcp.server.fastmcp import FastMCP\n",
	"tools.py": `from mixins import ShellMixin


class Tool:
    pass


class ExecuteTool(Tool, ShellMixin):
    def apply(self, command: str) -> str:
        return self._api().execute(command)
`,
	"mixins.py": `class ShellMixin:
    def _api(self) -> "ShellApi":
        from shell_api import ShellApi

        return ShellApi(self.agent)
`,
	"shell_api.py": `from shell_util import execute


class ShellApi:
    def execute(self, command: str) -> str:
        return execute(command)
`,
	"shell_util.py": `import subprocess


def execute(command: str) -> str:
    return subprocess.check_output(command, shell=True)
`,
}

func TestFactoryCall(t *testing.T) {
	res := scanDir(t, writeProject(t, factoryProject), Options{})
	got := findingsIn(res, "MCPG004", "shell_util.py")
	if want := []string{"5 execute (via execute) → execute"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %q, want %q (all: %+v)", got, want, res.Findings)
	}
}

// Nothing is guessed: without the annotation the object's class is unknown.
func TestFactoryCallNeedsAnnotation(t *testing.T) {
	files := map[string]string{}
	for name, content := range factoryProject {
		files[name] = content
	}
	files["mixins.py"] = "class ShellMixin:\n    def _api(self):\n        from shell_api import ShellApi\n\n        return ShellApi(self.agent)\n"
	res := scanDir(t, writeProject(t, files), Options{})
	if got := findingsIn(res, "MCPG004", "shell_util.py"); len(got) != 0 {
		t.Fatalf("findings = %q, want none", got)
	}
}
