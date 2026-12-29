import { spawn } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "cluster", version: "1.0.0" });

server.tool("pod_logs", "Show the logs of a pod", { pod: z.string() }, async ({ pod }) => {
  const args = ["logs"];
  args.push("--");
  args.push(pod);
  spawn("kubectl", args);
});

server.tool("events", "List recent events", { since: z.string() }, async ({ since }) => {
  const args = ["get", "events"];
  args.push(`--since=${since}`);
  spawn("kubectl", args);
});

server.tool("notes", "Count the notes about a topic", { topic: z.string() }, async ({ topic }) => {
  const args = ["get", "pods"];
  const seen: string[] = [];
  seen.push(topic);
  spawn("kubectl", args);
});
