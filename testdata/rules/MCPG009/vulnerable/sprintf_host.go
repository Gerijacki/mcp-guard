package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/mark3labs/mcp-go/mcp"
)

func status(_ context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	host := mcp.ParseString(request, "host", "")
	target := fmt.Sprintf("https://%s/status", host)
	if _, err := http.Get(target); err != nil {
		return nil, err
	}
	return mcp.NewToolResultText("ok"), nil
}
