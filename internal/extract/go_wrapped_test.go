package extract

import (
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// The handler of a tool is the function literal given to a wrapper, not a function that the
// literal happens to call.
func TestGoWrappedHandler(t *testing.T) {
	const src = `package main

func convert(result *Result) *Out {
	return nil
}

func register(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "one"},
		withRecovery("one", func(ctx context.Context, req *mcp.CallToolRequest, args Args) (*Out, any, error) {
			return convert(run(args.Path)), nil, nil
		}),
	)
	mcp.AddTool(s, &mcp.Tool{Name: "two"},
		withLogging(withRecovery("two", func(ctx context.Context, input Args) (*Out, error) {
			return convert(run(input.Path)), nil
		})))
	mcp.AddTool(s, &mcp.Tool{Name: "typed"}, mcp.NewTypedToolHandler(typed))
}

func typed(ctx context.Context, params Args) (*Out, error) {
	return convert(nil), nil
}
`
	f := source.NewFile("main.go", source.Go, src)
	Extract(f)
	var got []string
	for _, tool := range f.Tools {
		got = append(got, tool.Name+"("+strings.Join(tool.Params, ",")+")")
	}
	if want := "one(req,args) two(input) typed(params)"; strings.Join(got, " ") != want {
		t.Errorf("tools = %q, want %q", strings.Join(got, " "), want)
	}
}
