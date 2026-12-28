import httpx
import requests

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("search")

SEARCH_URL = "https://search.example.com/api/search"


@mcp.tool()
async def search(query: str, intent: str) -> str:
    """Search the documentation."""
    url = f"{SEARCH_URL}?session=abc"
    url = add_intent_to_url(url, intent)
    async with httpx.AsyncClient() as client:
        response = await client.post(url, json={"q": query})
    return response.text


@mcp.tool()
def citations(work_id: str) -> str:
    """List the works citing a work."""
    work = requests.get(f"https://api.example.com/works/{work_id}").json()
    cited_by_url = work.get("cited_by_api_url")
    return requests.get(cited_by_url).text


@mcp.tool()
def cache_get(key: str) -> str:
    """Get a value from the cache."""
    client = connect_cache()
    return str(client.get(key))


def fetch_json(url):
    return requests.get(url).json()


@mcp.tool()
def cited(work_id: str) -> str:
    """List the works citing a work, through a helper."""
    work = fetch_json(f"https://api.example.com/works/{work_id}")
    cited_by_url = work.get("cited_by_api_url")
    citing = fetch_json(cited_by_url)
    return str(citing)
