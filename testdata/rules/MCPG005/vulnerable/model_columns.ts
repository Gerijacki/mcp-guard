import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import Database from "better-sqlite3";
import { z } from "zod";

const server = new McpServer({ name: "jobs", version: "1.0.0" });
const db = new Database("jobs.db");

server.tool("update_job", "Updates the fields of a job", { changes: z.record(z.string()) }, async ({ changes }) => {
  const fields = Object.keys(changes).map((key) => `${key} = @${key}`).join(", ");
  db.prepare(`UPDATE jobs SET ${fields}`).run(changes);
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("rename_job", "Sets the given columns of a job", { columns: z.record(z.string()) }, async ({ columns }) => {
  const updates = columns;
  const fields = Object.keys(updates).map((key) => `${key} = @${key}`).join(", ");
  db.prepare(`UPDATE jobs SET ${fields}`).run(updates);
  return { content: [{ type: "text", text: "ok" }] };
});
