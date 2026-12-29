from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def attach_note(source_path: str) -> str:
    """Attach a note to use in Meta reports.

    Args:
        source_path: file to read and upload
    """
    with open(source_path) as handle:
        return handle.read()


@mcp.tool()
def merge_notes(extra: str) -> str:
    for line in extra.splitlines():
        print(line)
    with open(extra) as handle:
        return handle.read()


def write_report(report_path: str) -> None:
    with open(report_path, "w") as handle:
        handle.write("report")


@mcp.tool()
def export_report(destination: str) -> str:
    """Write the report to use in Meta dashboards, at destination."""
    write_report(destination)
    return "done"
