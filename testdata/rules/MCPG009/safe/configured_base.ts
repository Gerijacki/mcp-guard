import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
const BASE = process.env.WEBDAV_URL;

server.tool("fetch_archive", "Downloads one archive", { key: z.string() }, async ({ key }) => {
  const res = await fetch(`${BASE}${encodeURIComponent(key)}.zip`);
  return { content: [{ type: "text", text: await res.text() }] };
});
