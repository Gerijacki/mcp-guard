import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import Database from "better-sqlite3";
import { z } from "zod";

const server = new McpServer({ name: "jobs", version: "1.0.0" });
const db = new Database("jobs.db");

server.tool("set_column", "Sets one column of a job", { column: z.string() }, async ({ column }) => {
  const updates = { progress: 0 };
  updates[column] = 1;
  const fields = Object.keys(updates).map((key) => `${key} = @${key}`).join(", ");
  db.prepare(`UPDATE jobs SET ${fields}`).run(updates);
  return { content: [{ type: "text", text: "ok" }] };
});
