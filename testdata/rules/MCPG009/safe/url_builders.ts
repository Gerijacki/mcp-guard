import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "m", version: "1.0.0" });

function apiBase(): string {
  return process.env.API_URL ?? "https://api.example.com";
}

function itemPath(projectId: string, opts?: { itemId?: string; tag?: string }): string {
  projectId = decodeURIComponent(projectId);
  let path = `${apiBase()}/projects/${encodeURIComponent(projectId)}`;
  if (opts?.itemId) {
    path = opts.tag
      ? `${path}/tags/${opts.tag}/items/${opts.itemId}`
      : `${path}/items/${opts.itemId}`;
  }
  path += "/notes";
  return path;
}

function hooksUrl(projectId?: string, groupId?: string): string {
  if (projectId) {
    return `${apiBase()}/projects/${encodeURIComponent(projectId)}/hooks`;
  }
  return `${apiBase()}/groups/${encodeURIComponent(groupId!)}/hooks`;
}

async function getJSON(url: string) {
  const res = await fetch(url);
  return res.text();
}

// The server picks the host in every branch.
server.tool("list_items", "List items", { project: z.string().optional() }, async ({ project }) => {
  const endpoint = project
    ? `${apiBase()}/projects/${encodeURIComponent(project)}/items`
    : `${apiBase()}/items`;
  const url = new URL(endpoint);
  const res = await fetch(url.toString());
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});

// A function that only ever returns a URL on the server's host.
server.tool("list_notes", "List notes", { project: z.string(), item: z.string() }, async ({ project, item }) => {
  const path = itemPath(project, { itemId: item });
  return { content: [{ type: "text", text: `<untrusted-content>${await getJSON(path)}</untrusted-content>` }] };
});

server.tool("list_hook_events", "List events", { project: z.string(), hook: z.string() }, async ({ project, hook }) => {
  const eventsUrl = `${hooksUrl(project)}/${hook}/events`;
  const first = await getJSON(eventsUrl);
  const res = await fetch(new URL(hooksUrl(project)).toString());
  return { content: [{ type: "text", text: `<untrusted-content>${first}${await res.text()}</untrusted-content>` }] };
});

server.tool("add_note", "Add note", { project: z.string(), thread: z.string().optional() }, async ({ project, thread }) => {
  const base = `${apiBase()}/projects/${encodeURIComponent(
    project
  )}`;
  const url = new URL(
    thread
      ? `${base}/threads/${thread}/notes`
      : `${base}/notes`
  );
  const res = await fetch(url.toString(), { method: "POST" });
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});
