import docker
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("m")


@mcp.tool()
def run_in_container(container: str, command: str) -> str:
    """Run in a container."""
    box = docker.from_env().containers.get(container)
    return box.exec_run(["bash", "-c", f"cd /srv && {command}"]).output.decode()
