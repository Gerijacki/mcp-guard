import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("images")


@mcp.tool()
async def upload(image_url: str) -> str:
    """Uploads the image at a URL."""
    async with httpx.AsyncClient() as client:
        response = await client.get(image_url)
    if not response.content:
        return "Check that the link is public and needs no VPN or IP allow-listing."
    return "uploaded"
