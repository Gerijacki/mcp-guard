package main

import (
	"context"
	"github.com/go-rod/rod"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("fs", "1.0.0")
	s.AddTool(mcp.NewTool("publish",
		mcp.WithDescription("Publish an image"),
		mcp.WithString("path", mcp.Required()),
	), publish)
}

var input *rod.Element

func publish(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	p := req.GetString("path", "")
	if err := input.SetFiles([]string{p}); err != nil {
		return nil, err
	}
	return mcp.NewToolResultText("ok"), nil
}
