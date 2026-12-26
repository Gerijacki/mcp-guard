import { createSdkMcpServer, tool } from "@anthropic-ai/claude-agent-sdk";
import { execFile } from "node:child_process";
import { z } from "zod";

const ping = tool("ping", "Ping a host", { host: z.string() }, async (args) => {
  execFile("ping", ["-c", "1", "--", args.host]);
  return { content: [] };
});

export const server = createSdkMcpServer({ name: "diag", version: "1.0.0", tools: [ping] });
