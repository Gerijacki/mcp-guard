from mcp.server.fastmcp import FastMCP

mcp = FastMCP("browser")


@mcp.tool()
async def upload_logo(selector: str) -> str:
    await page.set_input_files(selector, "/srv/assets/logo.png")
    return "ok"


@mcp.tool()
async def save_pdf(paper: str) -> str:
    await page.pdf(path="/srv/out/page.pdf", format=paper)
    return "ok"
