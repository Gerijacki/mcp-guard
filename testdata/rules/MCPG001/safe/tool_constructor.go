// The same shape, with the path confined to the reports folder.
package tools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	mcpserver "example.com/project/mcp"
)

type safeReadParams struct {
	Path string `json:"path"`
}

func readOwnReport(ctx context.Context, args safeReadParams) (string, error) {
	full := filepath.Join("/srv/reports", args.Path)
	if !strings.HasPrefix(full, "/srv/reports/") {
		return "", errors.New("outside the reports folder")
	}
	data, err := os.ReadFile(full)
	return string(data), err
}

var ReadOwnReport = mcpserver.MustTool(
	"read_own_report",
	"Read a report from disk.",
	readOwnReport,
)
