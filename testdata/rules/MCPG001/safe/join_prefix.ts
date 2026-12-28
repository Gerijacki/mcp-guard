import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "data", version: "1.0.0" });

server.tool("read_data", "Read a data file", { name: z.string() }, async ({ name }) => {
  const full = path.join("/data", name);
  if (!full.startsWith("/data/")) throw new Error("outside");
  return { content: [{ type: "text", text: fs.readFileSync(full, "utf8") }] };
});
