import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


def write_note(name):
    with open(os.path.join("/srv/notes", name), "w") as handle:
        handle.write("x")


@mcp.tool()
def add_note(title: str) -> str:
    """Add a note."""
    title = os.path.basename(title)
    write_note(title)
    return "ok"


@mcp.tool()
def copy_note(title: str) -> str:
    """Copy a note."""
    write_note(title)
    return "ok"


@mcp.tool()
def late_note(subject: str) -> str:
    """Add a note, then log a safe version of its subject."""
    write_note(subject)
    subject = os.path.basename(subject)
    return subject


@mcp.tool()
def move_note(title: str, folder: str) -> str:
    """Move a note."""
    title = os.path.basename(title)
    target = os.path.join(folder, title)
    write_note(target)
    return "ok"
