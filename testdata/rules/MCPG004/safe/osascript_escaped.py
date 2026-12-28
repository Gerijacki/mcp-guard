import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notify")


@mcp.tool()
def open_app(name: str) -> str:
    quoted = name.replace("\\", "\\\\").replace('"', '\\"')
    subprocess.run(["osascript", "-e", f'tell application "{quoted}" to activate'], check=True)
    return "ok"
