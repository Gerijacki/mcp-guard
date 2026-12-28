import git
from openpyxl import Workbook
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("m")


@mcp.tool()
def export_report(output_path: str) -> str:
    """Write a report to a workbook."""
    wb = Workbook()
    wb.save(output_path)
    return "saved"


@mcp.tool()
def init_repository(repo_path: str) -> str:
    """Create a repository."""
    git.Repo.init(path=repo_path, mkdir=True)
    return "ok"


@mcp.tool()
def stage_files(files: list[str]) -> str:
    """Stage files."""
    repo = git.Repo("/srv/project")
    repo.index.add(files)
    return "staged"
