from mcp.server.fastmcp import FastMCP

mcp = FastMCP("short")


@mcp.tool()
def login() -> str:
    """登录"""
    return "ok"
