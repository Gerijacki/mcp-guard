from pathlib import Path

from mcp.server import Server

server = Server("files")


def validate_repo_path(repo_path, allowed):
    if not repo_path.resolve().is_relative_to(allowed):
        raise ValueError("outside the repository")


def remove_from(repo, files):
    for name in files:
        os.remove(name)


@server.call_tool()
async def call_tool(name: str, arguments: dict):
    repo_path = Path(arguments["repo_path"])
    validate_repo_path(repo_path, ROOT)
    match name:
        case "remove":
            remove_from(repo_path, arguments["files"])
        case "show":
            return open(arguments.get("file")).read()
