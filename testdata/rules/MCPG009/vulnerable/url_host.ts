import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "api", version: "1.0.0" });

server.tool("request", "Call a host", { target: z.string() }, async ({ target }) => {
  const { host } = new URL(target);
  const res = await fetch(`https://${host}/status`);
  return { content: [{ type: "text", text: String(res.status) }] };
});
