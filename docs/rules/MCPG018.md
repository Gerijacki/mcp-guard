# MCPG018: dns-rebinding

**Default severity:** medium · **CWE:** [CWE-346](https://cwe.mitre.org/data/definitions/346.html) · **OWASP:** [MCP07, ASI03](../owasp.md)

The server wires an MCP HTTP or SSE transport into its own web server on localhost, or turns off the protection its SDK has, without authentication and without checking the `Origin` or `Host` header. Binding to localhost does not keep web pages out: with [DNS rebinding](https://en.wikipedia.org/wiki/DNS_rebinding), a page the user visits can send requests to the server and call its tools. The official SDKs have published advisories for this ([TypeScript](https://github.com/advisories/GHSA-w48q-cv73-mx4w), [Python](https://github.com/advisories/GHSA-9h52-p55h-vw2f), [Go](https://github.com/advisories/GHSA-xw59-hvm2-8pj6)).

## Vulnerable

```ts
const app = express();
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
```

## Fixed

Reject requests with an unexpected `Host` or `Origin`:

```ts
const app = createMcpExpressApp(); // or: app.use(localhostHostValidation());
```

```python
sse = SseServerTransport("/messages/", security_settings=TransportSecuritySettings(
    enable_dns_rebinding_protection=True, allowed_hosts=["localhost:8000", "127.0.0.1:8000"]))
```

A token required on every request also stops the attack. If the server does not need HTTP, use stdio.

## How it is detected

A file that creates `StreamableHTTPServerTransport` or `SSEServerTransport` (TypeScript), or `StreamableHTTPSessionManager` or `SseServerTransport` (Python), starts a server bound to localhost, and shows no authentication, no `Origin`/`Host` check and none of the SDK switches that add one. These transports check nothing by themselves in any SDK version.

A Python or Go server that switches the SDK's protection off is reported too: `enable_dns_rebinding_protection=False`, `DisableLocalhostProtection: true` or `WithDisableLocalhostProtection(true)`, with no authentication and no host list or `Origin`/`Host` check in the file. A server that switches it off only for remote binds, and lists its hosts for the local one, is not.

Not reported: FastMCP, `createMcpExpressApp()` and the Go SDK handlers left as they are, since recent versions protect localhost; servers bound to all interfaces, which are [MCPG008](MCPG008.md); and a check set up in another file cannot be seen, so suppress with `mcp-guard:ignore MCPG018` in that case.
