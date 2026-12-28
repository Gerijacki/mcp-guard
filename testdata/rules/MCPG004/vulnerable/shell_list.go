package main

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("m", "1.0.0")
	s.AddTool(mcp.NewTool("exec_in_pod", mcp.WithDescription("Run in a pod"), mcp.WithString("command", mcp.Required())), execInPod)
}

func execInPod(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	command, err := req.RequireString("command")
	if err != nil {
		return nil, err
	}
	argv := []string{"/bin/sh", "-c", command}
	return runInPod(ctx, argv)
}
