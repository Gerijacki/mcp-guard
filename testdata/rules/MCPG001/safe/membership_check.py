import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


def load(path: str) -> str:
    with open(path) as handle:
        return handle.read()


@mcp.tool()
def read_note(note: str) -> str:
    """Read one of the notes of this folder."""
    files = os.listdir("/srv/notes")
    if note in files:
        return load(note)
    return "unknown note"
