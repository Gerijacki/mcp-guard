package main

import "github.com/mark3labs/mcp-go/server"

func main() {
	srv := server.NewStreamableHTTPServer(newServer(),
		server.WithDisableLocalhostProtection(true))
	_ = srv.Start("127.0.0.1:8080")
}
