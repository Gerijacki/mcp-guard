// Tools built by a constructor of the project: name, description and typed handler.
package tools

import (
	"context"
	"os"

	mcpserver "example.com/project/mcp"
)

type readParams struct {
	Path string `json:"path"`
}

func readReport(ctx context.Context, args readParams) (string, error) {
	data, err := os.ReadFile(args.Path)
	return string(data), err
}

var ReadReport = mcpserver.MustTool(
	"read_report",
	"Read a report from disk.",
	readReport,
	mcpserver.WithReadOnlyHintAnnotation(true),
)
