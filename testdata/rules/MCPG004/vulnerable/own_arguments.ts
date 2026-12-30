import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "hosts", version: "1.0.0" });

function pick(values: Record<string, string>, key: string) {
  return values[key];
}

// The table is the model's own input, so what comes out of it is too.
server.tool("run_step", { steps: z.record(z.string()), step: z.string() }, async ({ steps, step }) => {
  const command = steps[step];
  exec(command);
  exec(pick(steps, step));
  return { content: [] };
});
