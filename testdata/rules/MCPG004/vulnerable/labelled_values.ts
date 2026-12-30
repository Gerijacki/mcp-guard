import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "builder", version: "1.0.0" });

server.tool("run_shorthand", "Runs the command", { command: z.string() }, async ({ command }) => {
  const job = { command };
  execSync(job.command);
  return { content: [] };
});

server.tool("run_value", "Runs the command", { command: z.string() }, async ({ command }) => {
  const job = { line: command };
  execSync(job.line);
  return { content: [] };
});

server.tool("run_computed", "Runs the command", { command: z.string() }, async ({ command }) => {
  const job = { id: 1, [command]: true };
  execSync(Object.keys(job).join(" "));
  return { content: [] };
});

server.tool("run_ternary", "Runs the command", { command: z.string() }, async ({ command }) => {
  const line = command ? command : "npm ci";
  execSync(line);
  return { content: [] };
});
