# Changelog

## 0.1.0 (2026-12-21)
- Static mode: Python (mcp SDK `FastMCP` / `MCPServer`, third-party `fastmcp`) and TypeScript
  (`@modelcontextprotocol/sdk`, express) checks for bind address, authentication, Host/Origin allowlisting, CORS.
- Endpoint mode: loopback-only by default; anonymous `initialize`, foreign Host, foreign Origin, `tools/list`
  (streamable-http and legacy SSE).
- Text and `--json` reports with fix guidance.
