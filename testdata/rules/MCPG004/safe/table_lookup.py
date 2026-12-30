import subprocess

from mcp.server.fastmcp import FastMCP

from settings import load_hosts

mcp = FastMCP("hosts")


def host_config(alias):
    if not alias: return None
    hosts = load_hosts()
    return hosts[alias.lower()]


@mcp.tool()
def connect(alias: str) -> str:
    hosts = load_hosts()
    direct = hosts[alias]
    subprocess.run(direct["proxy_command"], shell=True)
    found = host_config(alias)
    subprocess.run(found["proxy_command"], shell=True)
    return "ok"
