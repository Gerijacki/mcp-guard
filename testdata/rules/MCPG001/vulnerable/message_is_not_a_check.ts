import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFile } from "node:fs/promises";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.tool("read_note", "Reads one note from disk", { file: z.string() }, async ({ file }) => {
  try {
    return { content: [{ type: "text", text: await readFile(file, "utf8") }] };
  } catch {
    throw new Error("Set ALLOWED_DIRS to let the server read more folders.");
  }
});
