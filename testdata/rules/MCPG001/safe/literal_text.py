import time

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("text")


@mcp.tool()
def build_info(manifest: str, report: str) -> str:
    """Reads the build files."""
    with open(f"manifest-{time.time()}.json") as fh:
        stamped = fh.read()
    with open("/srv/report.txt") as fh:
        return stamped + fh.read() + manifest + report
