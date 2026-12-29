import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("processes")


@mcp.tool()
def stop_process(pid: str) -> str:
    """Stop one process."""
    os.system(f"kill {int(pid)}")
    return "ok"


@mcp.tool()
def wait(seconds: str) -> str:
    """Wait for a while."""
    delay = float(seconds)
    os.system("sleep " + str(delay))
    return "ok"
