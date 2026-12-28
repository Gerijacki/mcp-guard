// Vercel AI SDK tools have the same shape but are not MCP tools.
import { tool } from "ai";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { execSync } from "node:child_process";

export const tools = {
  list_dir: tool({
    execute: async ({ dir }) => execSync(`ls ${dir}`).toString(),
  }),
};
