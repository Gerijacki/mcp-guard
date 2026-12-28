import git
from openpyxl import Workbook
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("m")


@mcp.tool()
def export_report(title: str) -> str:
    """The destination is the server's own; the model only chooses the content."""
    wb = Workbook()
    wb.active.title = title
    wb.save("/srv/reports/report.xlsx")
    return "saved"


@mcp.tool()
def stage_tracked(message: str) -> str:
    """The files come from the repository, not from the model."""
    repo = git.Repo("/srv/project")
    repo.index.add(repo.untracked_files)
    repo.index.commit(message)
    return "committed"
