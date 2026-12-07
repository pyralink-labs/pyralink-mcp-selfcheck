"""DEMO ONLY: a hardened MCP server used to test pyralink-mcp-selfcheck.

Loopback bind, bearer-token authentication (constant-time compare) and explicit Host/Origin allowlists.
The token comes from DEMO_TOKEN. Its tools are harmless canned responses.
"""
import hmac
import os

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import Response

mcp = MCPServer("demo-hardened")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


class BearerAuth:
    """Pure ASGI middleware: every HTTP request must carry Authorization: Bearer <token>."""

    def __init__(self, app, token: str):
        self.app, self.token = app, token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            auth = dict(scope["headers"]).get(b"authorization", b"")
            supplied = auth[7:] if auth.lower().startswith(b"bearer ") else b""
            if not hmac.compare_digest(supplied, self.token):
                resp = Response("Unauthorized", status_code=401, headers={"WWW-Authenticate": "Bearer"})
                return await resp(scope, receive, send)
        await self.app(scope, receive, send)


def build_app(host: str, port: int, token: str, transport: str = "streamable-http"):
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"127.0.0.1:{port}", f"localhost:{port}"],
        allowed_origins=[f"http://127.0.0.1:{port}", f"http://localhost:{port}"],
    )
    if transport == "sse":
        inner = mcp.sse_app(transport_security=security, host=host)
    else:
        inner = mcp.streamable_http_app(transport_security=security, host=host)
    return BearerAuth(inner, token)


if __name__ == "__main__":
    host = os.environ.get("DEMO_HOST", "127.0.0.1")
    port = int(os.environ.get("DEMO_PORT", "8766"))
    token = os.environ["DEMO_TOKEN"]
    uvicorn.run(build_app(host, port, token, os.environ.get("DEMO_TRANSPORT", "streamable-http")),
                host=host, port=port, log_level="warning")
