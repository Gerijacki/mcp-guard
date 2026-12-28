import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "m", version: "1.0.0" });

server.tool("get_status", "Get a status", { instance: z.string() }, async ({ instance }) => {
  const url = new URL(`${instance}/api/status`);
  const res = await fetch(url.toString());
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});
