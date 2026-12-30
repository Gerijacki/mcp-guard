import os
from urllib.parse import quote

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")
BASE = os.environ["WEBDAV_URL"]


@mcp.tool()
def fetch_archive(key: str) -> str:
    """Downloads one archive."""
    url = f"{BASE}{key}.zip"
    return requests.get(url).text


@mcp.tool()
def fetch_from(mirror: str) -> str:
    """Downloads from a mirror."""
    return requests.get(build_url(mirror, "/archive.zip")).text


@mcp.tool()
def fetch_path(path: str) -> str:
    """Downloads one path."""
    return requests.get(build_url(BASE, path)).text


@mcp.tool()
def fetch_encoded_host(host: str) -> str:
    """Downloads from a host."""
    return requests.get(f"https://{quote(host, safe='')}/archive.zip").text
