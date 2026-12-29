import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "browser", version: "1.0.0" });

// The server writes the host; the model only fills the path and the body.
server.tool("get_item", "Get an item", {}, async ({ id, body }) => {
  const response = await apiContext.post(`https://api.example.com/items/${id}`, { data: body });
  return { content: [{ type: "text", text: `<untrusted-content>${await response.text()}</untrusted-content>` }] };
});

// A lookup in the server's own context is not a request.
server.tool("setting", "Read a setting", {}, async ({ key }) => {
  return { content: [{ type: "text", text: String(appContext.get(key)) }] };
});
