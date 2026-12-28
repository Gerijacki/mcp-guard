import asyncio

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("build")


async def run_command(cmd_list, cwd=None):
    process = await asyncio.create_subprocess_exec(*cmd_list, cwd=cwd)
    return await process.wait()


@mcp.tool()
async def invoke(resource: str, template: str) -> int:
    """Invoke a resource locally."""
    cmd = ["sam", "local", "invoke", resource]
    cmd.extend(["--template", template])
    return await run_command(cmd)


@mcp.tool()
async def build(template: str) -> int:
    """Build the project."""
    return await run_command(["sam", "build", "--template", template])
