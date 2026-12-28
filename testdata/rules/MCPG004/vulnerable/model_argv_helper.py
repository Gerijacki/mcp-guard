import asyncio

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("runner")


async def run_command(cmd_list):
    process = await asyncio.create_subprocess_exec(*cmd_list)
    return await process.wait()


@mcp.tool()
async def fixed(name: str) -> int:
    """Show a container."""
    return await run_command(["docker", "inspect", name])


@mcp.tool()
async def free(program: str, argument: str) -> int:
    """Run a program."""
    cmd = [program, argument]
    return await run_command(cmd)
