package tools

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
)

type Tools struct{ db *sql.DB }

// Registered in another file: s.AddTool(tool, t.Describe)
func (t *Tools) Describe(_ context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	table := mcp.ParseString(request, "table_name", "")
	query := fmt.Sprintf("PRAGMA table_info(%s)", table)
	if _, err := t.db.Query(query); err != nil {
		return nil, err
	}
	return mcp.NewToolResultText("ok"), nil
}
