package scanner

import (
	"reflect"
	"testing"
)

// A package of the module is found by its import path, whatever the folder it was cloned into
// is called, and also when it sits right under the root.
func TestGoModulePackages(t *testing.T) {
	files := map[string]string{
		"go.mod": "// a comment\nmodule github.com/example/notes-mcp\n\ngo 1.23\n",
		"main.go": `package main

import (
	"context"

	"github.com/example/notes-mcp/store"
)

func register(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "read_note"}, func(ctx context.Context, req *mcp.CallToolRequest, args Args) (*Out, any, error) {
		return store.ReadNote(args.Path), nil, nil
	})
}
`,
		"store/store.go": `package store

import "os"

func ReadNote(path string) []byte {
	b, _ := os.ReadFile(path)
	return b
}
`,
	}
	res := scanDir(t, writeProject(t, files), Options{})
	got := findingsIn(res, "MCPG001", "store/store.go")
	if want := []string{"6 read_note (via ReadNote)"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %q, want %q (all: %+v)", got, want, res.Findings)
	}

	// Another module's package of the same folder name is not this one.
	files["main.go"] = "package main\n\nimport (\n\t\"context\"\n\n\t\"github.com/other/lib/store\"\n)\n" + files["main.go"][len("package main\n\nimport (\n\t\"context\"\n\n\t\"github.com/example/notes-mcp/store\"\n)\n"):]
	res = scanDir(t, writeProject(t, files), Options{})
	if got := findingsIn(res, "MCPG001", "store/store.go"); len(got) != 0 {
		t.Fatalf("followed into an unrelated package: %q", got)
	}
}
