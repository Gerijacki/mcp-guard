import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFileSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "browser", version: "1.0.0" });

// What follows the package name is for the package, and a value after one of its flags
// is that flag's value.
server.tool("open_page", { session: z.string() }, async ({ session }) => {
  execFileSync("npx", ["--yes", "agent-browser", "--session", session, "--json"]);
  return { content: [] };
});
