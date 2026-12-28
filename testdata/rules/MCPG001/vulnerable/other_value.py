from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("other-value")
ROOT = Path("/srv/data").resolve()


@mcp.tool()
def copy_report(source: str, destination: str) -> str:
    path = (ROOT / source).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("outside root")
    data = path.read_text()
    with open(destination, "w") as out:
        out.write(data)
    return "ok"
