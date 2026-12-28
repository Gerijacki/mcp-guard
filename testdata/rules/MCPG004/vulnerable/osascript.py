import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notify")


@mcp.tool()
def open_app(name: str) -> str:
    script = f'tell application "{name}" to activate'
    subprocess.run(["osascript", "-e", script], check=True)
    return "ok"
