import logging

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")

# Never set enable_dns_rebinding_protection=False on a local server.
logging.warning("do not pass enable_dns_rebinding_protection=False here")

mcp.run(transport="streamable-http")
