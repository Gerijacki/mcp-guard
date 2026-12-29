import os
import shlex

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("git")


def run(command):
    os.system(command)


@mcp.tool()
def show_log(ref: str) -> str:
    """Show the log of a ref."""
    quoted = shlex.quote(ref)
    run(f"git log {quoted}")
    return "ok"
