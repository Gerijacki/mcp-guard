import { tool } from "@supabase/mcp-utils";
import type { ServerContext } from "@modelcontextprotocol/server";
import { execSync } from "node:child_process";

export function getTools() {
  return {
    list_dir: injectableTool({
      ...toolDefs.list_dir,
      execute: async ({ dir }, ctx: ServerContext) => {
        return execSync(`ls ${dir}`).toString();
      },
    }),
  };
}
