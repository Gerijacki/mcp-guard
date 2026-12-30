import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "runner", version: "1.0.0" });

server.tool("build", "Builds the project under a label", { label: z.string() }, async ({ label }) => {
  const job = { command: "npm run build" };
  job.label = label;
  execSync(job.command);
  return { content: [{ type: "text", text: job.label }] };
});

server.tool("rebuild", "Rebuilds the project", { note: z.string() }, async ({ note }) => {
  let job = { command: "npm run build" };
  job.note = note;
  job = { command: "npm ci" };
  execSync(job.note);
  return { content: [] };
});
