import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("builder")


@mcp.tool()
def build(command: str) -> str:
    """Builds the project and records who asked."""
    line = plan(command="make build", retries=2)
    subprocess.run(line, shell=True)
    return command
