from mcp.server.fastmcp import FastMCP

mcp = FastMCP("browser")


@mcp.tool()
async def upload(selector: str, file_path: str) -> str:
    await page.set_input_files(selector, file_path)
    return "ok"


@mcp.tool()
async def save_pdf(output: str) -> str:
    await page.pdf(path=output)
    return "ok"
