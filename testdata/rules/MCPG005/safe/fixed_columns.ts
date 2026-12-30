import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import Database from "better-sqlite3";
import { z } from "zod";

const server = new McpServer({ name: "jobs", version: "1.0.0" });
const db = new Database("jobs.db");

server.tool("update_progress", "Records the progress of a job", { progress: z.string(), message: z.string() }, async ({ progress, message }) => {
  const updates = {
    progress: progress,
    current_message: message,
  };
  const fields = Object.keys(updates).map((key) => `${key} = @${key}`).join(", ");
  db.prepare(`UPDATE jobs SET ${fields}`).run(updates);
  return { content: [{ type: "text", text: "ok" }] };
});
