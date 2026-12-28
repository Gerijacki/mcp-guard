from mcp.server.fastmcp import FastMCP
from .models import Note, search_index

mcp = FastMCP("m")


@mcp.tool()
def add_note(text: str) -> str:
    """save() and index.add() of an ORM or a search index are not file writes."""
    note = Note(text=text)
    note.save(text)
    search_index.index.add(text)
    return "ok"
