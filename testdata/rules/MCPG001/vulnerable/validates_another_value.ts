import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";
import * as path from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "modes", version: "1.0.0" });

function validateMode(mode: string): void {
  if (!/^[a-zA-Z0-9_-]+$/.test(mode)) {
    throw new Error("invalid mode");
  }
}

function load(file: string): string {
  return fs.readFileSync(file, "utf-8");
}

function entryPath(mode: string, entry: string): string {
  validateMode(mode);
  return path.join("/srv/state", mode, entry);
}

server.tool("read_entry", { section: z.string(), item: z.string() }, async ({ section, item }) => {
  const file = entryPath(section, item);
  return load(file);
});
