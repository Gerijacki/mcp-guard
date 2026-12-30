import os
from urllib.parse import quote, urljoin

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")
BASE = os.environ["WEBDAV_URL"]


@mcp.tool()
def fetch_archive(key: str) -> str:
    """Downloads one archive."""
    url = f"{BASE}{quote(key, safe='')}.zip"
    return requests.get(url).text


@mcp.tool()
def trash_item(item: str) -> str:
    """Moves one item to the trash."""
    client = get_client()
    url = build_url(client.endpoint, f"/{client.library}/items/{item}")
    return requests.patch(url).text


@mcp.tool()
def read_item(item: str) -> str:
    """Reads one item."""
    return requests.get(urljoin(BASE, "/items/" + item)).text
