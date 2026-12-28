import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "crawl", version: "1.0.0" });

server.tool("crawl_status", { id: z.string() }, async ({ id }) => {
  const res = await fetch(`https://api.example.com/crawl/${id}`);
  const body = await res.json();
  let current = body.next as string | null;
  while (current) {
    const page = await (await fetch(current)).json();
    current = page.next ?? null;
  }
  return { content: [{ type: "text", text: "done" }] };
});
