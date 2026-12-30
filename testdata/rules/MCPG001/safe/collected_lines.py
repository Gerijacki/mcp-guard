from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("reports")
BOARD = Path("/srv/board/main.txt")


@mcp.tool()
def review(maker: str) -> str:
    """Reviews the board for one maker."""
    findings = rules_for(maker)
    findings.extend(audit(BOARD.read_text(encoding="utf-8")))
    findings.append(open("/srv/board/notes.txt").read())
    return "\n".join(findings)
