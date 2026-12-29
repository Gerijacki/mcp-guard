import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cluster")


@mcp.tool()
def pod_logs(pod: str) -> str:
    """Show the logs of a pod."""
    command = ["kubectl", "logs", "--"]
    command.append(pod)
    return subprocess.check_output(command, text=True)


@mcp.tool()
def events(since: str) -> str:
    """List recent events."""
    command = ["kubectl", "get", "events"]
    command.append(f"--since={since}")
    command += ["--field-selector=type=" + since]
    return subprocess.check_output(command, text=True)
