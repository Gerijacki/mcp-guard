import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "notify", version: "1.0.0" });

server.tool("notify", { title: z.string() }, async ({ title }) => {
  const script = `display notification "${title}"`;
  execFile("osascript", ["-e", script]);
  return { content: [] };
});
