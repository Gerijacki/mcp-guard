package extract

import (
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A project registry builds a metadata object per tool and hands it the function to run.
func TestPythonHandlerRegistry(t *testing.T) {
	f := source.NewFile("t.py", source.Python, `from mcp.server import Server


class Registry:
    def __init__(self):
        self._tools = {
            names.READ: ToolMetadata(
                name=names.READ,
                description=docs[names.READ],
                input_schema=Schema(type="object"),
                handler=self.read_note,
            ),
            "write": ToolMetadata(name="write_note", description="Write a note.", inputSchema={}, handler=write_note),
        }
        log = StreamHandler(name="console", handler=self.close)
        app.add(Route(name="home", handler=home, schema=Page))
        other = ToolMetadata(name="x", input_schema={}, handler=self.missing)
        # ToolMetadata(name="y", input_schema={}, handler=self.close)

    async def read_note(self, path: str, limit: int = 0) -> str:
        return path

    def close(self, stream):
        return stream


def write_note(path, text):
    return path


def home(request):
    return request
`)
	Extract(f)
	var got []string
	for _, tool := range f.Tools {
		got = append(got, tool.Name+"("+strings.Join(tool.Params, ",")+")"+tool.Description)
	}
	want := "read_note(path,limit) write_note(path,text)Write a note."
	if strings.Join(got, " ") != want {
		t.Errorf("tools = %q, want %q", strings.Join(got, " "), want)
	}
}
