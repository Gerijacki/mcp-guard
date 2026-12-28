import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .checks import validate_file_read_path

mcp = FastMCP("files")


@mcp.tool()
def import_data(content: str, file_format: str) -> str:
    """Import data through a temporary file."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=f".{file_format}") as handle:
        handle.write(content.encode())
        temp_path = handle.name
    with open(temp_path) as fh:
        return fh.read()


@mcp.tool()
def read_params(params_file: str) -> str:
    """Read a parameters file from the project."""
    checked = validate_file_read_path(params_file)
    with open(checked) as fh:
        return fh.read()


@mcp.tool()
def refresh_entry(key: str, expire: int) -> str:
    """Refresh the expiry of a cache entry."""
    client = connect_cache()
    client.touch(key, expire)
    return "ok"
