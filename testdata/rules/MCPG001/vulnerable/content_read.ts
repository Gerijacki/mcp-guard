import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";

const server = new McpServer({ name: "copy", version: "1.0.0" });

// The destination is fixed, but the data is a file the model names.
server.tool("stage", "Stage a file", {}, async ({ source }) => {
  fs.writeFileSync("/srv/staged/file", fs.readFileSync(source));
  return { content: [{ type: "text", text: "ok" }] };
});
