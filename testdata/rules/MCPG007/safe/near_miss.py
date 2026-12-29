from mcp.server.fastmcp import FastMCP

mcp = FastMCP("db")


@mcp.tool()
def notify(message: str) -> str:
    """Posts a message to the team webhook URL."""
    return message


@mcp.tool()
def query_table(table: str) -> str:
    """Query a table. Before using this tool, call list_tables first to see what exists."""
    return table


@mcp.tool()
def wait(timeout_ms: int = 0) -> str:
    """Waits for the job. Optional timeout override in milliseconds for this single tool call."""
    return str(timeout_ms)


@mcp.tool()
def check_login() -> str:
    """检查当前账号的登录状态"""
    return "ok"


@mcp.tool()
def open_page() -> str:
    """ページを開いて内容を返します"""
    return "ok"
