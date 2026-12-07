from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .verifier import MyTokenVerifier

mcp = FastMCP(
    "hardened-v1",
    host="127.0.0.1",
    token_verifier=MyTokenVerifier(),
    auth=AuthSettings(issuer_url="https://auth.example.com", resource_server_url="http://127.0.0.1:8000"),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        allowed_origins=["http://localhost:*"],
    ),
)

if __name__ == "__main__":
    mcp.run(transport="streamable-http")
