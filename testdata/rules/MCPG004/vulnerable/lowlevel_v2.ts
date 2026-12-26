import { Server } from "@modelcontextprotocol/server";
import { exec } from "node:child_process";

const server = new Server({ name: "lowlevel-v2", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler("tools/call", async (request, ctx) => {
  exec(`ls ${request.params.arguments?.dir}`);
  return { content: [] };
});
