import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec as run } from "node:child_process";
import * as proc from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "aliases", version: "1.0.0" });

server.tool("renamed", { host: z.string() }, async ({ host }) => {
  run(`ping -c 1 ${host}`);
});

server.tool("namespaced", { host: z.string() }, async ({ host }) => {
  proc.execSync(`ping -c 1 ${host}`);
});
