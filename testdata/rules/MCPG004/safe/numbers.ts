import { exec } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "window", version: "1.0.0" });

server.tool("resize", "Resize the window", { width: z.string(), height: z.string() }, async ({ width, height }) => {
  exec(`osascript -e "set bounds to {0, 0, ${Number(width)}, ${Number.parseInt(height, 10)}}"`);
});

server.tool("move", "Move the window", { left: z.string() }, async ({ left }) => {
  const column = parseInt(left, 10);
  exec("move-window " + column);
});
