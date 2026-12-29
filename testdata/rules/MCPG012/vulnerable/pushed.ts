import { spawn } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "cluster", version: "1.0.0" });

server.tool("pod_logs", "Show the logs of a pod", { pod: z.string() }, async ({ pod }) => {
  const args = ["logs"];
  args.push(pod);
  spawn("kubectl", args);
});
