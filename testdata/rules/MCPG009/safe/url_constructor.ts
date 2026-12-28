import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "m", version: "1.0.0" });

function apiBase(): string {
  return process.env.API_URL ?? "https://api.example.com";
}

// The server picks the host; the model's value is only a path segment.
server.tool("get_project", "Get a project", { id: z.string() }, async ({ id }) => {
  const url = new URL(
    `${apiBase()}/projects/${encodeURIComponent(id)}`
  );
  url.searchParams.append("view", "full");
  const res = await fetch(url.toString());
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});
