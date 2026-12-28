import logging

from mcp.server.fastmcp import FastMCP

logger = logging.getLogger(__name__)
mcp = FastMCP("identity")


@mcp.tool()
def create_provider(credential_provider_vendor: str, secret_arn: str) -> str:
    """Create a credential provider."""
    logger.info("vendor=%s secret=%s", credential_provider_vendor, secret_arn)
    return "ok"
