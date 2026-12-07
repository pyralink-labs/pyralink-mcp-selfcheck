"""Rule catalogue and fix guidance. Rule ids are stable; wording may change."""

FIX_BIND = (
    "Bind to loopback (127.0.0.1) unless the server really must be reachable from other machines. "
    "If it must, put it behind an authenticated reverse proxy / private network and keep the Host/Origin "
    "allowlist and authentication below enabled. In Docker, publish as 127.0.0.1:PORT:PORT unless you need "
    "wider exposure; binding 0.0.0.0 INSIDE a container is fine if the published port is restricted."
)

FIX_AUTH_PY = (
    "Require credentials on every HTTP request. With the Python MCP SDK pass a token verifier and AuthSettings "
    "to the server constructor (FastMCP in mcp 1.x, MCPServer in mcp 2.x), or wrap the ASGI app in middleware "
    "that checks an Authorization: Bearer token with hmac.compare_digest. Never leave the endpoint open "
    "just because it is 'internal'."
)

FIX_AUTH_TS = (
    "Require credentials on every HTTP request. With @modelcontextprotocol/sdk use the bearer-auth middleware "
    "(requireBearerAuth from server/auth/middleware/bearerAuth.js) with a token verifier, or add an Express "
    "middleware that validates an Authorization: Bearer token (constant-time compare) before the MCP route."
)

FIX_HOST_PY = (
    "Enable Host/Origin allowlisting (DNS-rebinding protection) explicitly:\n"
    "    from mcp.server.transport_security import TransportSecuritySettings\n"
    "    security = TransportSecuritySettings(\n"
    "        enable_dns_rebinding_protection=True,\n"
    "        allowed_hosts=['127.0.0.1:*', 'localhost:*', 'mcp.example.com'],\n"
    "        allowed_origins=['http://localhost:*', 'https://app.example.com'],\n"
    "    )\n"
    "and pass it as transport_security=security to the server / run() / streamable_http_app(). "
    "Check the docs for your installed SDK version for the exact parameter name."
)

FIX_HOST_TS = (
    "Enable Host/Origin allowlisting. With @modelcontextprotocol/sdk use the Express helper that validates the "
    "Host header (createMcpExpressApp / hostHeaderValidation, depending on your SDK version), or set "
    "enableDnsRebindingProtection: true with allowedHosts and allowedOrigins on the "
    "StreamableHTTPServerTransport / SSEServerTransport options, and reject unknown Origin headers."
)

FIX_CORS = (
    "Do not use a wildcard CORS policy on an MCP endpoint. Allow only the specific browser origins you "
    "operate, and keep authentication enabled."
)

FIX_COMPOSE = (
    "Publish the port on loopback only, for example  ports: ['127.0.0.1:8000:8000'], or put the service on a "
    "private network behind an authenticating reverse proxy."
)

# --- endpoint mode -------------------------------------------------------
FIX_ENDPOINT_AUTH = (
    "Require credentials for initialize and every other MCP request (see the static-mode guidance for your "
    "SDK). Unauthenticated callers should receive 401 with a WWW-Authenticate header."
)

FIX_ENDPOINT_HOST = (
    "Reject requests whose Host header is not on an allowlist (421/403). This blocks DNS-rebinding, where a "
    "web page the operator visits is made to talk to the local server under an attacker-controlled hostname."
)

FIX_ENDPOINT_ORIGIN = (
    "Reject requests that carry an Origin header you did not allow (403). Browsers always send Origin on "
    "cross-site requests, so this stops malicious web pages from driving a local or internal MCP server."
)
