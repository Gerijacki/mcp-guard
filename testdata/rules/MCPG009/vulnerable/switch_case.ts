import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "switch", version: "1.0.0" });

server.tool("web", { action: z.string(), url: z.string() }, async (args) => {
  switch (args.action) {
    case "get": {
      const input = args;
      const res = await fetch(input.url);
      return { content: [{ type: "text", text: await res.text() }] };
    }
    default: {
      return { content: [] };
    }
  }
});
