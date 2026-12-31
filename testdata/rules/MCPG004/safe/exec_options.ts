import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "runner", version: "1.0.0" });

// Only the first argument is the command: the environment does not reach the shell's parser.
server.tool("run_agents", { topic: z.string() }, async ({ topic }) => {
  const env = { ...process.env, TOPIC: topic };
  execSync("npx agents", { env });
  execSync("npx agents --report", { env: { TOPIC: topic }, input: topic });
  return { content: [] };
});
