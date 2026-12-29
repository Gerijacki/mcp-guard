from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
BASE = Path("/srv/notes")


def note_path(name: str) -> Path:
    candidate = BASE / name
    if not candidate.is_relative_to(BASE):
        log("outside")
    return candidate


@mcp.tool()
def load_note(name: str) -> str:
    """Reads one note."""
    path = note_path(name)
    return path.read_text()
