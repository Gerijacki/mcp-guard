package main

import (
	"context"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Args struct{ Target string }

func register(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "build", Description: "Builds a target"},
		func(ctx context.Context, req *mcp.CallToolRequest, args Args) (*mcp.CallToolResult, any, error) {
			return nil, nil, runMake(ctx, args.Target)
		})
}

// The context comes first, as it does in most Go helpers.
func runMake(ctx context.Context, target string) error {
	return exec.CommandContext(ctx, "sh", "-c", "make "+target).Run()
}
