"""DEMO ONLY: a deliberately insecure-by-default MCP server used to test pyralink-mcp-selfcheck.

Never deploy this. It binds 0.0.0.0 by default, has no authentication and switches Host/Origin
protection off. Tests run it with DEMO_HOST=127.0.0.1 so it is only ever reachable on loopback.
Its tools are harmless (they return canned text) and exist so tools/list has something to show.
"""
import os

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

mcp = MCPServer("demo-insecure")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


@mcp.tool()
def read_file(path: str) -> str:
    """Demo stand-in for a sensitive tool: returns canned text, touches no files."""
    return "demo only"


if __name__ == "__main__":
    host = os.environ.get("DEMO_HOST", "0.0.0.0")
    port = int(os.environ.get("DEMO_PORT", "8765"))
    transport = os.environ.get("DEMO_TRANSPORT", "streamable-http")
    mcp.run(
        transport,
        host=host,
        port=port,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
