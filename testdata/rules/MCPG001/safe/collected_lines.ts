import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFile } from "node:fs/promises";
import { z } from "zod";

const server = new McpServer({ name: "reports", version: "1.0.0" });

server.tool("review", "Reviews the board for one maker", { maker: z.string() }, async ({ maker }) => {
  const findings = rulesFor(maker);
  findings.push(await readFile("/srv/board/notes.txt", "utf8"));
  return { content: [{ type: "text", text: findings.join("\n") }] };
});
