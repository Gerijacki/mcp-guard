import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


def write_note(relative):
    with open(os.path.join("/srv/notes", relative), "w") as handle:
        handle.write("x")


@mcp.tool()
def add_note(title: str) -> str:
    """Add a note."""
    title = os.path.basename(title)
    target = os.path.join("incoming", title)
    write_note(target)
    return "ok"


@mcp.tool()
def copy_note(title: str) -> str:
    """Copy a note."""
    target = os.path.join("incoming", title)
    write_note(target)
    return "ok"
