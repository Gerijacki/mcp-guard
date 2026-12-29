import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cluster")


@mcp.tool()
def pod_logs(pod: str) -> str:
    """Show the logs of a pod."""
    command = ["kubectl", "logs"]
    command.append(pod)
    return subprocess.check_output(command, text=True)


@mcp.tool()
def get_resource(kind: str, namespace: str) -> str:
    """Get resources of one kind."""
    command = ["kubectl", "get"]
    command += [kind]
    command.extend(["-o", "json"])
    return subprocess.check_output(command, text=True)
