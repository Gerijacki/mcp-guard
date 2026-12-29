from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")

NOTES = Path("/srv/notes/latest.txt")


@mcp.tool()
def save(content: str) -> str:
    NOTES.write_text(content)
    Path("/srv/notes/copy.txt").write_bytes(content.encode())
    return "ok"
