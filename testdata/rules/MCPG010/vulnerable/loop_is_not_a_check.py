import pickle

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("state")


@mcp.tool()
def restore_state(blobs: str) -> str:
    """Restore a state saved in Meta sessions."""
    for blob in blobs.split(","):
        pickle.loads(bytes.fromhex(blob))
    return "ok"
