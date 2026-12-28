import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "pages", version: "1.0.0" });

server.tool("next_page", { cursor: z.object({ next: z.string() }) }, async (args) => {
  const link = args.next;
  const res = await fetch(link);
  return { content: [{ type: "text", text: await res.text() }] };
});
