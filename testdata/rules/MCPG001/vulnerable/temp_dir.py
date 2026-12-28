import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")


@mcp.tool()
def write_event(project_dir: str, data: str) -> str:
    """Write an event file into the project."""
    _, event_path = tempfile.mkstemp(suffix=".json", dir=project_dir)
    Path(event_path).write_text(data)
    return event_path


@mcp.tool()
def mark(path: str) -> str:
    """Create an empty marker file."""
    Path(path).touch(exist_ok=True)
    return "ok"
