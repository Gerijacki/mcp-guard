package main

import (
	"context"
	"os"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("notes", "1.0.0")
	s.AddTool(mcp.NewTool("save",
		mcp.WithDescription("Save a note"),
		mcp.WithString("text", mcp.Required()),
	), save)
}

func save(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	text := req.GetString("text", "")
	if err := os.WriteFile("/srv/notes/latest.txt", []byte(text), 0o600); err != nil {
		return nil, err
	}
	return mcp.NewToolResultText("ok"), nil
}
