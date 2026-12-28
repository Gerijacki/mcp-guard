import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { exec } from "./cluster.js";

const server = new McpServer({ name: "m", version: "1.0.0" });

// The list reaches a shell through an API that is not child_process.
server.tool("exec_in_pod", "Run in a pod", { pod: z.string(), command: z.string() }, async ({ pod, command }) => {
  const shell = "/bin/sh";
  const commandArr = [shell, "-c", command];
  await exec.exec("default", pod, "app", commandArr);
  return { content: [] };
});
