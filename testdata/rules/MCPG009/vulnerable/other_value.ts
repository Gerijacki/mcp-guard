import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "other-value", version: "1.0.0" });
const ALLOWED_HOSTS = new Set(["api.example.com"]);

server.tool("mirror", { source: z.string(), target: z.string() }, async ({ source, target }) => {
  if (!ALLOWED_HOSTS.has(new URL(source).hostname)) throw new Error("host not allowed");
  const res = await fetch(source);
  await fetch(target, { method: "POST", body: await res.text() });
  return { content: [] };
});
