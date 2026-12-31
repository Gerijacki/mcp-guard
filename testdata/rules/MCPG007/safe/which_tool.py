from mcp.server.fastmcp import FastMCP

mcp = FastMCP("panels")


@mcp.tool()
def read_panels(dashboard: str) -> str:
    """List the panels of a dashboard. Panels without a query string are run with run_panel rather than a query tool."""
    return dashboard
