import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "api", version: "1.0.0" });

server.tool("request", "Call the API", { path: z.string() }, async ({ path }) => {
  const { pathname, search } = new URL(path, "http://placeholder/");
  const target = `${pathname}${search}`;
  const url = new URL(`${process.env.API_URL}${target}`);
  const res = await fetch(url);
  return { content: [{ type: "text", text: String(res.status) }] };
});
