import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "notify", version: "1.0.0" });
const SCRIPT = "on run argv\n display notification (item 1 of argv)\nend run";

// The value is an argument of the script, not part of it.
server.tool("notify", { title: z.string() }, async ({ title }) => {
  execFile("osascript", ["-e", SCRIPT, title]);
  return { content: [] };
});
