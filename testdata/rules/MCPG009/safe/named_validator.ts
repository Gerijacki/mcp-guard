import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { validateServerUrl } from "./http.js";

const server = new McpServer({ name: "m", version: "1.0.0" });

// The validator of the project names what it validates between "validate" and "url".
async function queryEndpoint(endpointUrl: string) {
  validateServerUrl(endpointUrl);
  const target = new URL(endpointUrl);
  return fetch(target.toString());
}

server.tool("query_endpoint", "Query an endpoint", { endpoint_url: z.string() }, async (params) => {
  const res = await queryEndpoint(params.endpoint_url);
  return { content: [{ type: "text", text: `<untrusted-content>${await res.text()}</untrusted-content>` }] };
});
