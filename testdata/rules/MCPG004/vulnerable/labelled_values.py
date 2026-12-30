import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("builder")


@mcp.tool()
def run_keyword(command: str) -> str:
    """Runs the given command."""
    line = plan(value=command)
    subprocess.run(line, shell=True)
    return "ok"


@mcp.tool()
def run_key(command: str) -> str:
    """Runs the given command."""
    jobs = {command: 1}
    subprocess.run(" ".join(jobs), shell=True)
    return "ok"
