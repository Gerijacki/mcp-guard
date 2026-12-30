import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "runner", version: "1.0.0" });

server.tool("run_spread", "Runs the given command", { command: z.string() }, async (args) => {
  const options = { ...args };
  execSync(options.command);
  return { content: [] };
});

server.tool("run_list", "Runs the given words", { word: z.string() }, async ({ word }) => {
  const head = [word];
  const all = [...head, "--quiet"];
  execSync(all.join(" "));
  return { content: [] };
});

server.tool("run_field", "Runs the chosen script", { script: z.string() }, async ({ script }) => {
  const job = { name: "build" };
  job.script = script;
  execSync(job.script);
  return { content: [] };
});
