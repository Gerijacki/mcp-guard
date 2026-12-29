import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "m", version: "1.0.0" });

const API = "https://api.example.com";

// One return uses the value as the whole URL.
function resolveUrl(target: string): string {
  if (target.startsWith("/")) {
    return `${API}${target}`;
  }
  return target;
}

// The value is the host.
function hostUrl(host: string): string {
  return `https://${host}/status`;
}

// Fixed at first, replaced by the value in a branch.
function overridable(override?: string): string {
  let url = `${API}/status`;
  if (override) {
    url = override;
  }
  return url;
}

async function get(url: string) {
  return (await fetch(url)).text();
}

server.tool("resolve_target", "Resolve", { target: z.string() }, async ({ target }) => {
  const url = resolveUrl(target);
  return { content: [{ type: "text", text: `<untrusted-content>${await get(url)}</untrusted-content>` }] };
});

server.tool("check_status", "Status", { host: z.string() }, async ({ host }) => {
  const res = await fetch(hostUrl(host));
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});

server.tool("apply_override", "Override", { override: z.string() }, async ({ override }) => {
  const url = overridable(override);
  const res = await fetch(url);
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});

// One branch of the ternary is the model's value.
server.tool("use_mirror", "Mirror", { mirror: z.string().optional() }, async ({ mirror }) => {
  const endpoint = mirror ? mirror : `${API}/status`;
  const res = await fetch(endpoint);
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});
