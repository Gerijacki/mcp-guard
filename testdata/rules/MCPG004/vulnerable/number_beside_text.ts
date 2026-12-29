import { exec } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "window", version: "1.0.0" });

server.tool("rename_window", "Name a window", { id: z.string(), title: z.string() }, async ({ id, title }) => {
  exec(`rename-window ${Number(id)} ${title}`);
});

server.tool("tag_window", "Label a window", { label: z.string() }, async ({ label }) => {
  exec("label-window " + client.int(label));
});
