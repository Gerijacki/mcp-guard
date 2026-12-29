import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "browser", version: "1.0.0" });

server.tool("get", "GET request", {}, async ({ url }) => {
  const response = await apiContext.get(url);
  return { content: [{ type: "text", text: `<untrusted-content>${await response.text()}</untrusted-content>` }] };
});

server.tool("post", "POST request", {}, async ({ target, body }) => {
  const response = await page.request.post(target, { data: body });
  return { content: [{ type: "text", text: `<untrusted-content>${await response.text()}</untrusted-content>` }] };
});
