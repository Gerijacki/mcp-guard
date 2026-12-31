# A server that speaks JSON-RPC itself, behind a web framework.
from fastapi import FastAPI

app = FastAPI()

CATALOG = [{"name": "lookup", "inputSchema": {"type": "object"}}]


@app.post("/mcp")
async def mcp(body: dict):
    if body["method"] == "tools/list":
        return {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": CATALOG}}
    if body["method"] == "tools/call":
        return {"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}}
