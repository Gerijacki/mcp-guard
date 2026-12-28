package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

// filepath.Join cleans its result, so checking the prefix afterwards contains the path.
func readData(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := req.GetString("name", "")
	full := filepath.Join("/data", name)
	if !strings.HasPrefix(full, "/data/") {
		return nil, errors.New("outside")
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	return mcp.NewToolResultText(string(b)), nil
}

func register(s *server.MCPServer) {
	s.AddTool(mcp.NewTool("read_data", mcp.WithString("name")), readData)
}
