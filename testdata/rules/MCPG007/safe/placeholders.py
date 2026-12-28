from mcp.server.fastmcp import FastMCP

mcp = FastMCP("docs")


@mcp.tool()
def create_provider(name: str) -> str:
    """Create an OAuth2 provider.

    CLI equivalent: create --client-id <id> --client-secret <secret> --name <name>
    """
    return name


@mcp.tool()
def validate_schema(path: str) -> str:
    """Validate a schema file.

    Path traversal attempts such as ../../../etc/passwd are rejected.
    """
    return path


@mcp.tool()
def run_query(query: str) -> str:
    """Run a query. IMPORTANT: You must include a valid data store ID in the FROM clause."""
    return query


@mcp.tool()
def get_metric(dimension: str) -> str:
    """When using group_by_dimension, you must include that dimension in schema_dimension_keys."""
    return dimension
