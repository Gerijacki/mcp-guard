import shlex
from subprocess import run

from fastmcp import FastMCP

mcp = FastMCP("aliases")


@mcp.tool()
def argv(host: str) -> str:
    return run(["ping", "-c", "1", "--", host], capture_output=True).stdout


@mcp.tool()
def quoted(host: str) -> str:
    return run(f"ping -c 1 {shlex.quote(host)}", shell=True).stdout


@mcp.tool()
def mention(host: str) -> str:
    return "use run(host, shell=True) by hand"
