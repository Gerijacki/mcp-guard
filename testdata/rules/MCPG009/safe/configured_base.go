// The destination is the server the operator configured: the model only picks what to ask it for.
package tools

import (
	"context"
	"net/http"
	"strings"

	mcpserver "example.com/project/mcp"
)

type seriesParams struct {
	Source string `json:"source"`
	Path   string `json:"path"`
}

func listSeries(ctx context.Context, args seriesParams) (any, error) {
	client, err := newMetricsClient(ctx, args.Source)
	if err != nil {
		return nil, err
	}
	resourceURL := client.baseURL + "/api/sources/" + args.Source + "/series"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, resourceURL, nil)
	return req, err
}

func callAPI(ctx context.Context, args seriesParams) (any, error) {
	cfg := configFrom(ctx)
	target := strings.TrimRight(cfg.URL, "/") + args.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	return req, err
}

func renderPanel(ctx context.Context, args seriesParams) (any, error) {
	baseURL := configFrom(ctx).URL
	renderURL, err := buildRenderURL(baseURL, args)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, renderURL, nil)
	return req, err
}

var ListSeries = mcpserver.MustTool("list_series", "List series.", listSeries)
var CallAPI = mcpserver.MustTool("call_api", "Call the API.", callAPI)
var RenderPanel = mcpserver.MustTool("render_panel", "Render a panel.", renderPanel)
