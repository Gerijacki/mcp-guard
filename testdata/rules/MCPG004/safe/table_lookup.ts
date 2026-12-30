import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "node:child_process";
import { z } from "zod";
import { loadHosts } from "./settings.js";

const server = new McpServer({ name: "hosts", version: "1.0.0" });

async function hostConfig(alias: string) {
  if (!alias) return null;
  const hosts = await loadHosts();
  return hosts[String(alias).toLowerCase()] || null;
}

// The model picks which entry is used; whoever wrote the settings chose what is in it.
server.tool("connect", { alias: z.string() }, async ({ alias }) => {
  const hosts = await loadHosts();
  const direct = hosts[alias];
  exec(direct.proxyCommand);
  const found = await hostConfig(alias);
  exec(`${found.proxyCommand} --quiet`);
  return { content: [] };
});
