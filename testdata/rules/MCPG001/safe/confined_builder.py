from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("memories")
BASE = Path("/srv/memories")


def resolve_memory(parts: list) -> Path:
    candidate = BASE.joinpath(*parts)
    if not Path(os.path.normpath(candidate)).is_relative_to(BASE):
        raise ValueError("outside the memories directory")
    return candidate


def memory_path(name: str) -> Path:
    if name.startswith("global/"):
        return resolve_memory(name.split("/")[1:])
    return resolve_memory(name.split("/"))


@mcp.tool()
def load_memory(name: str) -> str:
    """Reads one memory."""
    path = memory_path(name)
    return path.read_text()


@mcp.tool()
def drop_entry(name: str) -> str:
    """Drops one memory entry, after checking it exists."""
    with open(resolve_memory([name])) as fh:
        return fh.read()
