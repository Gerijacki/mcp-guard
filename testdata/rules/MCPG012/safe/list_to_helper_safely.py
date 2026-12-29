import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cluster")


def run(command):
    return subprocess.check_output(command, text=True)


@mcp.tool()
def pod_logs(pod: str) -> str:
    """Show the logs of a pod."""
    command = ["kubectl", "logs", "--"]
    command.append(pod)
    return run(command)
