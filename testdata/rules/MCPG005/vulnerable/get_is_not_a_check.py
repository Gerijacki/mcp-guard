import sqlite3

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("catalog")
db = sqlite3.connect("catalog.db")


@mcp.tool()
def list_rows(filters: dict) -> list:
    """List rows to show in Meta reports."""
    table = filters.get("table")
    return db.execute(f"SELECT * FROM {table}").fetchall()
