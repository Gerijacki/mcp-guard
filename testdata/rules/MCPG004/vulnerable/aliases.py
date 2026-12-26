import subprocess as sp
from os import system as sh
from subprocess import check_output, run

from fastmcp import FastMCP

mcp = FastMCP("aliases")


@mcp.tool()
def from_import(host: str) -> str:
    return run(f"ping -c 1 {host}", shell=True)


@mcp.tool()
def module_alias(host: str) -> str:
    return sp.run(f"ping -c 1 {host}", shell=True)


@mcp.tool()
def function_alias(host: str) -> None:
    sh("ping -c 1 " + host)


@mcp.tool()
def check(host: str) -> bytes:
    return check_output("ping -c 1 " + host, shell=True)
