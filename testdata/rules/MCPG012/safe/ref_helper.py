import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("scan")


@mcp.tool()
def diff_scan(base_ref: str) -> str:
    """Show the changes since a ref."""
    validate_git_ref(base_ref)
    return subprocess.run(["git", "diff", base_ref, "--"], capture_output=True, text=True).stdout
