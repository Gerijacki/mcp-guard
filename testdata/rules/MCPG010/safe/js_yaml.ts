import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as yaml from "js-yaml";

const server = new McpServer({ name: "y", version: "1.0.0" });

// js-yaml 4 builds only data from load() unless it is given another schema.
server.tool("parse", "Parse YAML", {}, async ({ text }) => {
  const a = yaml.load(text);
  const b = yaml.load(text, { schema: yaml.DEFAULT_SCHEMA });
  return { content: [{ type: "text", text: JSON.stringify([a, b]) }] };
});
