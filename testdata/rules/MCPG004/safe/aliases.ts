import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile as run } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "aliases", version: "1.0.0" });

server.tool("argv", { host: z.string() }, async ({ host }) => {
  run("ping", ["-c", "1", "--", host]);
});
