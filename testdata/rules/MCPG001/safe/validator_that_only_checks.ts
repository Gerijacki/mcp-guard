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

server.tool("read_state", { mode: z.string() }, async ({ mode }) => {
  validateMode(mode); return load(path.join("/srv/state", mode));
});

server.tool("read_config", { section: z.string() }, async ({ section }) => {
  const checked = validateMode(section), text = load(path.join("/srv/config", section));
  return text;
});

function statePath(mode: string): string {
  validateMode(mode);
  return path.join("/srv/state", `${mode}.json`);
}

server.tool("read_mode", { mode: z.string() }, async ({ mode }) => {
  const file = statePath(mode);
  return load(file);
});
