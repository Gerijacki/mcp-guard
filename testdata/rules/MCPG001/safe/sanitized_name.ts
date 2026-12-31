import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { unlinkSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "sessions", version: "1.0.0" });

function sessionFile(id: string): string {
  // Only letters, digits, "_" and "-" survive: no separator and no "..".
  const safe = id.replace(/[^a-zA-Z0-9_-]/g, "_");
  return join("/var/lib/sessions", `${safe}.json`);
}

server.tool("drop_session", { id: z.string() }, async ({ id }) => {
  const file = sessionFile(id);
  unlinkSync(file);
  return { content: [] };
});

function checkedSessionFile(id: string): string {
  if (!validateSessionId(id)) {
    throw new Error("bad session id");
  }
  return join("/var/lib/sessions", `${id}.json`);
}

server.tool("restore_session", { id: z.string() }, async ({ id }) => {
  const file = checkedSessionFile(id);
  unlinkSync(file);
  return { content: [] };
});
