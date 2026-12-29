import { spawn } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "cluster", version: "1.0.0" });

async function forward(args: string[]) {
  return spawn("kubectl", args);
}

server.tool("port_forward", "Forward a local port", { target: z.string() }, async ({ target }) => {
  const args = ["port-forward", "--"];
  args.push(target);
  await forward(args);
});

server.tool("events", "List recent events", { since: z.string() }, async ({ since }) => {
  const args = ["get", "events"];
  args.push(`--since=${since}`);
  await forward(args);
});

server.tool("pods", "List the pods of the cluster", { label: z.string() }, async ({ label }) => {
  const seen = [label];
  await forward(["get", "pods"]);
});
