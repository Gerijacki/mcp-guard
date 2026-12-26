import subprocess

from mcp.server import Server, ServerRequestContext
from mcp import types


async def handle_call_tool(ctx: ServerRequestContext, params: types.CallToolRequestParams):
    target = params.arguments["dir"]
    return subprocess.run(["ls", "--", target], capture_output=True)


server = Server("lowlevel-v2", on_call_tool=handle_call_tool)
