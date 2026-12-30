import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "child_process";
import { z } from "zod";

const server = new McpServer({ name: "review", version: "1.0.0" });

const listBranches = (folder: string) => execSync(`git -C "${folder}" branch --list`);

export function validateBaseBranch(folder: string) {
  const branches = listBranches(folder);
  return { isValid: branches.length > 0 };
}

server.tool("review_changes", { repository: z.string() }, async ({ repository }) => {
  return validateBaseBranch(repository);
});
