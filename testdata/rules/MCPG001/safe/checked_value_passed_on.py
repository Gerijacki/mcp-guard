import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")


def store(directory, content):
    with open(os.path.join(directory, "notes.txt"), "w") as handle:
        handle.write(content)


def show(path):
    with open(path) as handle:
        return handle.read()


@mcp.tool()
def write_note(directory: str, content: str) -> str:
    """Write the notes of a directory."""
    validate_path(directory)
    store(directory, content)
    return "ok"


@mcp.tool()
def read_note(directory: str, name: str) -> str:
    """Read one note of a directory."""
    full = validate_path(os.path.join(directory, name))
    return show(full)


@mcp.tool()
def read_all(arguments: dict) -> str:
    """Read the file the request names."""
    validate_paths(arguments)
    return show(arguments["file"])


@mcp.tool()
def read_any(name: str) -> str:
    """Read a file below the roots."""
    for root in ALLOWED_DIRS:
        ensure_within(root)
    return show(name)
