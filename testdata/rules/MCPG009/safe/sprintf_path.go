package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/mark3labs/mcp-go/mcp"
)

const registry = "https://registry.example.com"

// The host is a constant; the model only chooses the path.
func docs(_ context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	id := mcp.ParseString(request, "id", "")
	target, err := url.Parse(fmt.Sprintf("%s/v1/%s", registry, id))
	if err != nil {
		return nil, err
	}
	if _, err := http.Get(target.String()); err != nil {
		return nil, err
	}
	return mcp.NewToolResultText("ok"), nil
}
