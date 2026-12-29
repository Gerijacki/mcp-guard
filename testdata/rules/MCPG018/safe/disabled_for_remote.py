from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings


def build(host: str) -> FastMCP:
    if host in ("127.0.0.1", "localhost"):
        settings = TransportSecuritySettings(allowed_hosts=["localhost:*", "127.0.0.1:*"])
    else:
        settings = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    mcp = FastMCP("notes", host=host, transport_security=settings)
    mcp.run(transport="streamable-http")
    return mcp
