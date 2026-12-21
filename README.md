# Pyralink MCP self-check

A free, open-source **defensive** check for people who run [MCP](https://modelcontextprotocol.io) servers.
Point it at your own project or your own local endpoint and it tells you, in plain pass / warn / fail terms,
whether the server is exposed by default and how to fix it.

It looks for the configuration mistakes behind many MCP exposure reports:

* an HTTP / SSE / streamable-http transport **bound to `0.0.0.0`** (all interfaces),
* **no authentication** on that transport,
* **no Host / Origin allowlisting** (DNS-rebinding protection), so any web page the operator visits can talk to a
  "local" server,
* wildcard CORS, and Docker Compose ports published on every interface.

Standard library only. No telemetry. Nothing is uploaded. MIT licensed.

> Built by **Michael O. Adedeji**, Pyralink Innovation Ltd ([pyralink.co.uk](https://pyralink.co.uk)).

## Install

```bash
pip install pyralink-mcp-selfcheck        # once published
# or from a clone:
pip install .
```

Python 3.9+. (To run the test-suite: `pip install -e ".[test]"`.)

## Usage

### Mode 1: static (read a local project)

```bash
pyralink-mcp-selfcheck static ./my-mcp-server
pyralink-mcp-selfcheck static ./my-mcp-server/server.py --json
```

It reads source and config files; it never imports or runs your code. It understands:

| Ecosystem | What it recognises |
|---|---|
| Python `mcp` SDK (`FastMCP` in 1.x, `MCPServer` in 2.x) and `fastmcp` | `run(transport="sse" / "streamable-http" / "http")`, `sse_app()`, `streamable_http_app()`, `host="0.0.0.0"`, `TransportSecuritySettings(...)` (disabled, wildcard, missing `allowed_hosts` / `allowed_origins`), `token_verifier` / `AuthSettings` / bearer-token middleware, `CORSMiddleware` with `*` |
| TypeScript / JS `@modelcontextprotocol/sdk` + express | `StreamableHTTPServerTransport`, `SSEServerTransport`, `app.listen(port)` with no host (Node binds all interfaces), `listen(..., "0.0.0.0")`, `enableDnsRebindingProtection`, `allowedHosts`, `allowedOrigins`, `createMcpExpressApp`, `hostHeaderValidation`, `requireBearerAuth`, `cors()` / `origin: "*"` |
| Deployment files | `Dockerfile`, `docker-compose.yml`, `.env`, `*mcp*.json/yaml/toml` for `0.0.0.0` hosts, network `--transport` flags and compose ports published on all interfaces |

Test, fixture and dependency directories (`tests/`, `node_modules/`, `.venv/`, ...) are skipped; add
`--include-tests` to scan test directories.

### Mode 2: local endpoint (probe a running server)

```bash
pyralink-mcp-selfcheck endpoint http://127.0.0.1:8000/mcp          # streamable-http
pyralink-mcp-selfcheck endpoint http://127.0.0.1:8000/sse          # legacy SSE (auto-detected from /sse)

# server needs a token? Put it in an env var (keeps it out of shell history and the report):
MCP_TEST_TOKEN=... pyralink-mcp-selfcheck endpoint http://127.0.0.1:8000/mcp --bearer-env MCP_TEST_TOKEN
```

What it does:

1. `initialize` **without credentials**. Success means anonymous callers can use the server
   (`warn` on loopback, `fail` on a network-reachable target, or with `--strict`).
2. `initialize` with a **foreign `Host` header** (`pyralink-selfcheck.invalid`). It should be rejected (DNS-rebinding).
3. `initialize` with a **foreign `Origin` header** (`https://pyralink-selfcheck.invalid`). It should be rejected.
4. `tools/list` to show what an anonymous caller could see. **Tools are never called.**

If authentication answers first (401/403) the Host/Origin probes cannot be told apart from the auth layer, so
the report says "not evaluated" rather than a false pass. Supply a test credential with `--bearer-env` / `--header`
to evaluate them.

**Loopback only by default.** The target must be `localhost`, `127.0.0.0/8` or `::1`. Any other host is refused
(exit code 2) *before* any DNS lookup or connection, unless you pass `--i-own-this-target`.
Redirects are never followed.

### Options

| Option | Meaning |
|---|---|
| `--json` | machine-readable output (same findings, plus summary and footer) |
| `--fail-on {fail,warn,never}` | exit-code policy (default `fail`), handy for CI |
| `--strict` (endpoint) | anonymous access on loopback is a `fail` instead of `warn` |
| `--transport {auto,streamable-http,sse}` | override transport detection |
| `--timeout SECONDS` | per-request timeout (default 8) |
| `--insecure-tls` | skip TLS verification for a self-signed local certificate |
| `--i-own-this-target` | permit a non-loopback host that you own or are authorised to test |

Exit codes: `0` pass/warn only, `1` at least one fail, `2` usage error or refused target, `3` endpoint unreachable.

### Rule ids

| Id | Check |
|---|---|
| PMSC-S001 / S002 | bind address / Compose published ports |
| PMSC-S003 / S004 | Host allowlist / Origin allowlist (DNS-rebinding protection) |
| PMSC-S005 | wildcard CORS |
| PMSC-S010 | authentication on the HTTP transport |
| PMSC-E001 | anonymous `initialize` |
| PMSC-E002 / E003 | foreign Host / foreign Origin accepted |
| PMSC-E004 | `tools/list` visible (anonymous, or with your credentials) |

## Example

```text
$ pyralink-mcp-selfcheck endpoint http://127.0.0.1:8765/mcp
[FAIL] PMSC-E002  foreign Host header was accepted
       Fix:   Reject requests whose Host header is not on an allowlist (421/403). ...
[FAIL] PMSC-E003  foreign Origin header was accepted
[WARN] PMSC-E001  initialize succeeded without credentials
[WARN] PMSC-E004  tools/list is available to anonymous callers
Summary: 2 fail, 2 warn, 0 pass, 0 info   ->  overall: FAIL
```

## Responsible use

* Use it on servers **you own or are explicitly authorised to test**. It is a configuration check for blue
  teams, not an attack tool.
* Endpoint mode sends only `initialize`, the spec-required `notifications/initialized` handshake message and
  `tools/list`. It never calls tools, never writes, never brute-forces or guesses credentials, and never
  follows redirects. It is still network traffic: do not point it at systems you do not control.
* Non-loopback targets need `--i-own-this-target`. Passing it is your statement that you are authorised.
* A successful anonymous `initialize` creates a short-lived session on the server; it is not terminated explicitly.
* If you find a vulnerability in someone else's MCP server, report it privately to the maintainer. Do not use
  this tool to probe it.

## Limitations

* **Static mode is heuristic** (regular expressions, no data-flow analysis). It can miss issues (settings loaded
  from config, built dynamically or defined in another repo) and can raise false positives (for example an
  `Authorization` check that exists but is never applied to the MCP route). Treat findings as leads and confirm them.
* Authentication detected in code does not prove it covers every route; authentication enforced by a reverse
  proxy or gateway is invisible to static mode.
* Python 3.x `mcp` / `fastmcp` and TypeScript SDK APIs change between versions. The fix snippets are guidance:
  check your installed SDK's docs for exact parameter names.
* Endpoint mode is a point-in-time probe of one URL. It does not test OAuth flows, token scopes, rate limits,
  input validation inside tools, or anything behind authentication beyond Host/Origin handling and `tools/list`.
* Legacy SSE Host/Origin probes check that the event stream opens; POST-endpoint handling is not separately tested.
* Only Python and TypeScript/JavaScript servers are analysed statically (Go, Rust, Java, C# are not).
* A clean report is not a security review.

## Development

```bash
pip install -e ".[test]"
pytest -q
```

The suite starts two tiny demo MCP servers from `tests/demo_servers/` (one insecure by default, one hardened)
on `127.0.0.1` only and runs both modes against them, plus fixture projects for the static rules.
Never deploy the demo servers.

## Want an expert review?

This tool checks the common configuration mistakes. For a hands-on AI-agent / MCP security review (threat
modelling, tool-permission design, authorisation, prompt-injection exposure), see **Pyralink Innovation Ltd**:
[pyralink.co.uk](https://pyralink.co.uk).

## Security

To report a security issue in this tool privately, email **Michael O. Adedeji** at
[mike.ade@pyralink.co.uk](mailto:mike.ade@pyralink.co.uk). See [SECURITY.md](SECURITY.md).

## Licence

MIT. Copyright (c) 2026 Michael O. Adedeji, Pyralink Innovation Ltd.
