// A server that speaks JSON-RPC itself, behind a serverless function.
import type { VercelRequest, VercelResponse } from "@vercel/node";

const catalog = [{ name: "lookup", inputSchema: { type: "object" } }];

function dispatch(method: string) {
  switch (method) {
    case "tools/list":
      return { tools: catalog };
    case "tools/call":
      return { content: [] };
  }
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  res.status(200).json({ jsonrpc: "2.0", id: req.body.id, result: dispatch(req.body.method) });
}
