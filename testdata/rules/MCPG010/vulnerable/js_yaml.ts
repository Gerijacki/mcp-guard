import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import yaml from "js-yaml";

const server = new McpServer({ name: "y", version: "1.0.0" });

server.tool("parse", "Parse YAML", {}, async ({ text }) => {
  const value = yaml.load(text, { schema: yaml.DEFAULT_FULL_SCHEMA });
  return { content: [{ type: "text", text: JSON.stringify(value) }] };
});
