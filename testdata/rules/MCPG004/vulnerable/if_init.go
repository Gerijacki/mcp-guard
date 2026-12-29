package main

import (
	"context"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct{ Steps []any }

func register(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "run_steps", Description: "Runs the build steps"},
		func(ctx context.Context, req *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
			var commands []string
			for _, step := range in.Steps {
				if command, ok := step.(string); ok {
					commands = append(commands, command)
				}
			}
			return nil, nil, exec.Command("sh", "-c", commands[0]).Run()
		})
}
