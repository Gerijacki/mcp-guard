import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "s", version: "1.0.0" });

const API = process.env.API_URL ?? "https://api.example.com";

// What follows "?" or "#" cannot change the host.
server.tool("search", "Search", { q: z.string(), section: z.string() }, async ({ q, section }) => {
  const res = await fetch(`${API}?q=${q}`);
  const other = await fetch(`${API}#${section}`);
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}${await other.text()}</untrusted-content>` }] };
});
