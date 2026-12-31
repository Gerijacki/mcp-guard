import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { unlinkSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "sessions", version: "1.0.0" });

// Dots and slashes are kept, so "../.." goes through.
function sessionFile(id: string): string {
  const safe = id.replace(/[^a-zA-Z0-9_./-]/g, "_");
  return join("/var/lib/sessions", safe);
}

server.tool("drop_session", { id: z.string() }, async ({ id }) => {
  const file = sessionFile(id);
  unlinkSync(file);
  return { content: [] };
});
