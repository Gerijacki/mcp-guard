import { createSdkMcpServer, tool } from "@anthropic-ai/claude-agent-sdk";
import { exec } from "node:child_process";
import { z } from "zod";

const run = tool("run", "Run a diagnostic command", { cmd: z.string() }, async (args) => {
  exec(args.cmd);
  return { content: [] };
});

export const server = createSdkMcpServer({ name: "diag", version: "1.0.0", tools: [run] });
