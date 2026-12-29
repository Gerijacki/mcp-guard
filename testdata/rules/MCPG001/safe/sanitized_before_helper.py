import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("attachments")


def stage(name):
    with open(os.path.join("/srv/staging", name), "w") as handle:
        handle.write("x")


@mcp.tool()
def attach(filename: str = None) -> str:
    """Attach a file under a new name."""
    if filename:
        filename = os.path.basename(filename.strip())
        if not filename.endswith(".pdf"):
            filename += ".pdf"
    stage(filename)
    return "ok"


@mcp.tool()
def attach_inline(document: str) -> str:
    """Attach a document."""
    stage(os.path.basename(document))
    return "ok"


@mcp.tool()
def attach_below(filename: str) -> str:
    """Attach a file below the staging root."""
    filename = os.path.basename(filename)
    relative = os.path.join("incoming", filename)
    stage(relative)
    return "ok"
