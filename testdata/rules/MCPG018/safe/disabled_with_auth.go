package main

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	handler := mcp.NewStreamableHTTPHandler(newServer, &mcp.StreamableHTTPOptions{
		DisableLocalhostProtection: true,
	})
	_ = http.ListenAndServe("127.0.0.1:8080", requireBearerToken(handler))
}
