package main

import (
	"context"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct{ Name string }

var scripts = map[string]string{"build": "make build", "test": "make test"}

func register(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "run_script", Description: "Runs one of the known scripts"},
		func(ctx context.Context, req *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
			if script, ok := scripts[in.Name]; ok {
				return nil, nil, exec.Command("sh", "-c", script).Run()
			}
			return nil, nil, nil
		})
}
