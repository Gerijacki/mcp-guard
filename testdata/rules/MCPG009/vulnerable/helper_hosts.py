import requests

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("works")


def fetch_json(url):
    return requests.get(url).json()


@mcp.tool()
def get_work(work_id: str) -> str:
    """Get a work by id."""
    work = fetch_json(f"https://api.example.com/works/{work_id}")
    return str(work)


@mcp.tool()
def get_any(link: str) -> str:
    """Get any document."""
    document = fetch_json(link)
    return str(document)
