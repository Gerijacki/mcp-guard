from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("reports")


@mcp.tool()
def gather(name: str) -> str:
    """Collects the requested note."""
    found = []
    found.append(open(name).read())
    found.extend(Path(name).read_text().splitlines())
    return "\n".join(found)
