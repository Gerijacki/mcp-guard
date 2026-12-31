package extract

import (
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

func TestGoToolConstructors(t *testing.T) {
	src := `package tools

import mcpserver "example.com/project/mcp"

func listTeams(ctx context.Context, args ListParams) (any, error) { return nil, nil }

var ListTeams = mcpserver.MustTool(
	"list_teams",
	"Search for teams " +
		"by name.",
	listTeams,
)

var Elsewhere = mcpserver.MustTool("elsewhere", "Handler in another file.", handleElsewhere)

// Neither is a tool: no description literal, or no handler.
func build() {
	MustTool("a", cfg.Description, listTeams)
	MustTool("b", "a description", 3)
	RegisterTool("c", "d")
}
`
	f := source.NewFile("tools.go", source.Go, src)
	Extract(f)
	var names []string
	for _, tool := range f.Tools {
		names = append(names, tool.Name)
	}
	if len(f.Tools) != 2 || f.Tools[0].Name != "list_teams" || f.Tools[1].Name != "elsewhere" {
		t.Fatalf("tools = %v, want list_teams and elsewhere", names)
	}
	got := f.Tools[0]
	if got.Description != "Search for teams by name." || len(got.Params) != 1 || got.Params[0] != "args" || got.BodyTo <= got.BodyFrom {
		t.Errorf("list_teams = %+v", got)
	}
}

// Building a tool is not registering it: variants of one tool are often built side by side and
// only one of them is registered.
func TestGoConstructedToolsAreNotRegistrations(t *testing.T) {
	src := `package tools

import mcpserver "example.com/project/mcp"

var Full = mcpserver.MustTool("request", "Read and write.", full)
var ReadOnly = mcpserver.MustTool("request", "Read.", readOnly)
`
	f := source.NewFile("tools.go", source.Go, src)
	Extract(f)
	if len(f.Tools) != 2 || !f.Tools[0].Unregistered || !f.Tools[1].Unregistered {
		t.Fatalf("tools = %+v", f.Tools)
	}
}
