import os
import re

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sessions")


def session_file(session_id):
    safe = re.sub(r"[^a-zA-Z0-9_-]", "_", session_id)
    return os.path.join("/var/lib/sessions", safe + ".json")


@mcp.tool()
def drop_session(session_id: str) -> str:
    os.remove(session_file(session_id))
    return "ok"
