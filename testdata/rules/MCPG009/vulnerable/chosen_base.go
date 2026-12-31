// The model chooses the server, through the same shapes.
package tools

import (
	"context"
	"net/http"
	"strings"

	mcpserver "example.com/project/mcp"
)

type targetParams struct {
	URL string `json:"url"`
}

func probe(ctx context.Context, args targetParams) (any, error) {
	client, err := newProbeClient(ctx, args.URL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, client.baseURL+"/health", nil)
	return req, err
}

func fetchFrom(ctx context.Context, args targetParams) (any, error) {
	target := strings.TrimRight(args.URL, "/") + "/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	return req, err
}

func renderFrom(ctx context.Context, args targetParams) (any, error) {
	baseURL := args.URL
	renderURL, err := buildRenderURL(baseURL, args)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, renderURL, nil)
	return req, err
}

var Probe = mcpserver.MustTool("probe", "Check a server.", probe)
var FetchFrom = mcpserver.MustTool("fetch_from", "Fetch the status.", fetchFrom)
var RenderFrom = mcpserver.MustTool("render_from", "Render from a server.", renderFrom)
