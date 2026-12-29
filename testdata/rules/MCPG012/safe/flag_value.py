import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("images")


@mcp.tool()
def build_image(label: str) -> str:
    cmd = ["docker", "build", "--platform", "linux/amd64", "-t", f"{label}:latest", "."]
    return subprocess.run(cmd, capture_output=True, text=True).stdout
