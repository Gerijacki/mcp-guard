package extract

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

func TestPythonClassDecls(t *testing.T) {
	f := source.NewFile("t.py", source.Python, `from mcp import types


class ReadFileTool(base.Tool, Generic[T], metaclass=Meta):
    """Reads."""

    def apply(self, path: str) -> str:
        return path


class AbstractTool(Tool):
    @abstractmethod
    def apply(self) -> str:
        ...


class Tool(
    Component,
):
    def run(self):
        def apply(x):
            return x


class Empty(Tool):
`)
	Extract(f)
	if !f.UsesMCP {
		t.Error("UsesMCP = false")
	}
	var got []string
	for _, c := range f.Classes {
		s := c.Name + ":" + strings.Join(c.Bases, "+")
		if c.Tool != nil {
			s += "=" + c.Tool.Name + "(" + strings.Join(c.Tool.Params, ",") + ")" + c.Tool.Description
		}
		got = append(got, s)
	}
	want := []string{"ReadFileTool:Tool+Generic=read_file(path)Reads.", "AbstractTool:Tool", "Tool:Component", "Empty:Tool"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("classes = %q, want %q", got, want)
	}
	for class, name := range map[string]string{"Tool": "tool", "SafeDelete": "safe_delete"} {
		if got := toolClassName(class); got != name {
			t.Errorf("toolClassName(%s) = %q, want %q", class, got, name)
		}
	}
}

// The forms a handler factory takes, and what is analyzed in each.
func TestModuleToolHandlers(t *testing.T) {
	const logic = "function doIt({ path, mode }: P, ctx: C) {\n  return path;\n}\nconst arrow = async input => {\n  return input;\n};\nconst schemaObject = z.object({});\n"
	for name, c := range map[string]struct {
		handler string
		params  string
		body    bool
	}{
		"named":            {"create(schemaObject, doIt, getContext)", "path,mode", true},
		"arrow constant":   {"create(schemaObject, arrow)", "input", true},
		"inline":           {"create(schemaObject, (params: P) => doIt(params), () => undefined)", "params", true},
		"no parentheses":   {"create(schemaObject, async value => value)", "value", true},
		"direct":           {"async (args: A) => {\n  return args;\n}", "args", true},
		"option":           {"create({ schema: schemaObject, logicFunction: doIt })", "path,mode", true},
		"option inline":    {"create({ logicFunction: (p, e) => doIt(p, e) })", "p", true},
		"imported logic":   {"create(schemaObject, importedLogic, getContext)", "", false},
		"imported option":  {"create({ logicFunction: importedLogic })", "", false},
		"no factory":       {"sharedHandler;", "", false},
		"nothing injected": {"create(schemaObject, () => undefined)", "", false},
	} {
		src := logic + "export const schema = schemaObject.shape;\nexport const handler = " + c.handler + ";\n"
		f := source.NewFile("src/tools/do_it.ts", source.TypeScript, src)
		Extract(f)
		m := f.ModuleTool
		if m == nil {
			t.Errorf("%s: no module tool", name)
			continue
		}
		if m.Name != "do_it" || strings.Join(m.Params, ",") != c.params || m.HasBody() != c.body {
			t.Errorf("%s: tool %q params %v body %v, want params %q body %v", name, m.Name, m.Params, m.HasBody(), c.params, c.body)
		}
	}
}

func TestModuleToolNeedsBothExports(t *testing.T) {
	for _, src := range []string{"export const schema = {};\n", "export const handler = run;\n", "// export const schema = 1\nexport const handler = run;\n"} {
		f := source.NewFile("tools/x.ts", source.TypeScript, src)
		Extract(f)
		if f.ModuleTool != nil {
			t.Errorf("%q: module tool %+v", src, f.ModuleTool)
		}
	}
}
