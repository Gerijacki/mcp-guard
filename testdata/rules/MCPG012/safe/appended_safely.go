package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("cluster", "1.0.0")
	s.AddTool(mcp.NewTool("pod_logs", mcp.WithDescription("Show the logs of a pod")), podLogs)
}

func podLogs(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	pod, _ := req.RequireString("pod")
	args := []string{"logs", "--"}
	args = append(args, pod)
	out, _ := exec.CommandContext(ctx, "kubectl", args...).Output()
	return mcp.NewToolResultText(string(out)), nil
}
