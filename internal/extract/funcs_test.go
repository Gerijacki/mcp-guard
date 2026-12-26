package extract

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

func funcsOf(lang source.Language, src string) map[string]source.Func {
	f := source.NewFile("x", lang, src)
	Extract(f)
	out := map[string]source.Func{}
	for _, fn := range f.Funcs {
		out[fn.Name] = fn
	}
	return out
}

func TestTypeScriptSignatures(t *testing.T) {
	src := `export async function install(p: Params): Promise<{ content: { type: string }[] }> {
  marker(p);
}
export async function handle(name: string, args: Record<string, unknown>, opts?: Map<string, number>): Promise<Result<{ a: 1 }>> {
  marker(args);
}
const join = async (a: string): Promise<{ b: string }> => {
  marker(a);
};
function is(x: unknown): x is { y: number } {
  marker(x);
}
`
	funcs := funcsOf(source.TypeScript, src)
	for name, params := range map[string][]string{"install": {"p"}, "handle": {"name", "args", "opts"}, "join": {"a"}, "is": {"x"}} {
		fn := funcs[name]
		if !reflect.DeepEqual(fn.Params, params) {
			t.Errorf("%s params = %q, want %q", name, fn.Params, params)
		}
		if !strings.Contains(src[fn.BodyFrom:fn.BodyTo], "marker(") {
			t.Errorf("%s body = %q", name, src[fn.BodyFrom:fn.BodyTo])
		}
	}
}

func TestTypeScriptStaticMethods(t *testing.T) {
	src := `export class Markdownify {
  private static async fetchIt({ url }: { url: string }): Promise<{ text: string }> {
    marker(url);
  }
  instance(x: string) {
    marker(x);
  }
}
`
	funcs := funcsOf(source.TypeScript, src)
	if fn := funcs["fetchIt"]; fn.Owner != "Markdownify" || !reflect.DeepEqual(fn.Params, []string{"url"}) {
		t.Errorf("static method = %+v", fn)
	}
	if _, ok := funcs["instance"]; ok {
		t.Error("instance methods are not resolvable and must not be listed")
	}
}

func TestPythonCallStyleRegistration(t *testing.T) {
	src := `def export(variant: str) -> str:
    """Export a variant."""
    return variant


def other(x: str) -> str:
    return x


def register(mcp: FastMCP) -> None:
    mcp.tool()(export)
    mcp.tool(name="renamed")(other)
`
	f := source.NewFile("x.py", source.Python, src)
	Extract(f)
	var got []string
	for _, tool := range f.Tools {
		got = append(got, tool.Name+" "+strings.Join(tool.Params, ","))
	}
	if want := []string{"export variant", "renamed x"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tools = %q, want %q", got, want)
	}
}
