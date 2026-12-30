import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("review")


def validate_branch(folder: str) -> str:
    return subprocess.check_output(f"git -C {folder} branch --list", shell=True, text=True)


@mcp.tool()
def review_changes(repository: str) -> str:
    return validate_branch(repository)
