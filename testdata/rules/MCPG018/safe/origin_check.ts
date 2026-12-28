import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(express.json());
const server = new McpServer({ name: "local", version: "1.0.0" });

app.post("/mcp", async (req, res) => {
  if (req.headers.origin && req.headers.origin !== "http://localhost:3000") return res.status(403).end();
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(3000, "127.0.0.1");
