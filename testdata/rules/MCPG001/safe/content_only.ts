import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const server = new McpServer({ name: "apply", version: "1.0.0" });

// The server names the file; the model only fills it.
server.tool("apply", "Apply a manifest", {}, async ({ manifest }) => {
  const tempFile = path.join(os.tmpdir(), `applied-${Date.now()}.yaml`);
  fs.writeFileSync(tempFile, manifest);
  await fs.promises.appendFile("/srv/log/applied.yaml", manifest, "utf8");
  return { content: [{ type: "text", text: "ok" }] };
});
