import { spawn } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { assertSafeArgv } from "../security/flags.js";

const server = new McpServer({ name: "cluster", version: "1.0.0" });

async function forward(args: string[]) {
  assertSafeArgv(args);
  return spawn("kubectl", args);
}

server.tool("port_forward", "Forward a local port", { target: z.string() }, async ({ target }) => {
  const args = ["port-forward"];
  args.push(target);
  await forward(args);
});
