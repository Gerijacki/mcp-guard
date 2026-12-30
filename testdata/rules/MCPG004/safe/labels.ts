import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "builder", version: "1.0.0" });

server.tool("build", "Builds the project", { cwd: z.string() }, async ({ cwd }) => {
  execSync("npm run build", { cwd: "/srv/app" });
  return { content: [{ type: "text", text: cwd }] };
});

server.tool("rebuild", "Rebuilds the project", { note: z.string() }, async ({ note }) => {
  const job = { id: 1, note: "npm ci" };
  execSync(job.note);
  return { content: [{ type: "text", text: note }] };
});
