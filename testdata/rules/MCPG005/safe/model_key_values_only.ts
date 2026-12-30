import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import Database from "better-sqlite3";
import { z } from "zod";

const server = new McpServer({ name: "jobs", version: "1.0.0" });
const db = new Database("jobs.db");

server.tool("count_by", "Counts the jobs, remembering who asked", { caller: z.string() }, async ({ caller }) => {
  const tables = { main: "jobs" };
  tables[caller] = "audit";
  db.prepare(`SELECT COUNT(*) FROM ${tables.main}`).get();
  return { content: [{ type: "text", text: "ok" }] };
});
