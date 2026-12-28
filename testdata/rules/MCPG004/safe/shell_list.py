import shlex
import docker
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("m")


@mcp.tool()
def show_file(container: str, path: str) -> str:
    """The script is fixed; the value is a positional argument of it, never parsed."""
    box = docker.from_env().containers.get(container)
    return box.exec_run(["sh", "-c", 'cat "$1"', "sh", path]).output.decode()


@mcp.tool()
def show_quoted(container: str, path: str) -> str:
    """The value is quoted for the shell."""
    box = docker.from_env().containers.get(container)
    return box.exec_run(["sh", "-c", "cat " + shlex.quote(path)]).output.decode()
