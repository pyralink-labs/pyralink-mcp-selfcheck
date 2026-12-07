"""Mode 1: static analysis of a local project directory or config file.

Heuristic, regex-based and read-only. It never imports or executes the code it scans. Findings are
leads for a human to confirm, not proof; see the README for limitations.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import rules
from .models import FAIL, INFO, PASS, WARN, Finding, Report

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", "dist", "build", ".next", ".nuxt", "site-packages", "vendor", "target", ".idea", ".vscode",
}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "e2e"}
PY_EXT = {".py"}
TS_EXT = {".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".cts", ".jsx"}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env"}
MAX_BYTES = 1_000_000

# ---- patterns -----------------------------------------------------------
PY_MCP_MARK = re.compile(r"\b(FastMCP|MCPServer|fastmcp|StreamableHTTPSessionManager|SseServerTransport)\b|"
                         r"^\s*(from|import)\s+mcp\b", re.M)
TS_MCP_MARK = re.compile(r"@modelcontextprotocol/sdk|\bMcpServer\b|from\s+['\"]fastmcp['\"]|mcp-handler")

PY_NET = [
    re.compile(r"""\btransport\s*=\s*["'](sse|streamable[-_]http|http)["']"""),
    re.compile(r"\.(sse_app|streamable_http_app|http_app)\s*\("),
    re.compile(r"\b(SseServerTransport|StreamableHTTPSessionManager|StreamableHTTPServerTransport)\b"),
    re.compile(r"\brun_(sse|streamable_http|http)_async\b"),
]
TS_NET = [
    re.compile(r"\b(StreamableHTTPServerTransport|SSEServerTransport|StreamableHTTPServer)\b"),
    re.compile(r"""\btransportType\s*:\s*["'](sse|httpStream|http)["']"""),
    re.compile(r"""\.start\(\s*\{[^}]*transportType\s*:\s*["'](sse|httpStream)["']""", re.S),
]
INFRA_NET = re.compile(r"""(?i)(--transport[=\s]+|\bMCP_TRANSPORT\s*[=:]\s*|\bTRANSPORT\s*[=:]\s*)["']?(sse|streamable[-_]http|http)\b""")

BIND_ALL_LITERAL = re.compile(r"""["'](0\.0\.0\.0|::|\[::\])["']""")
INFRA_BIND_ALL = re.compile(
    r"""(?ix)(host|bind|listen|addr)[\w_-]*["']?\s*[=:\s]\s*["']?(0\.0\.0\.0|\[::\])(?![\w.])""")

PY_AUTH = [
    re.compile(r"\b(token_verifier|auth_server_provider|AuthSettings|TokenVerifier|BearerAuthBackend|"
               r"RequireAuthMiddleware|StaticTokenVerifier|JWTVerifier|BearerAuthProvider|OAuthProvider)\b"),
    re.compile(r"\bauth\s*=\s*(?!None\b)[A-Za-z_]"),
    re.compile(r"\b(compare_digest|HTTPBearer|APIKeyHeader|AuthenticationMiddleware|HTTPBasic)\b"),
    re.compile(r"""(?i)headers(\.get\(|\[)\s*["'](authorization|x-api-key)["']"""),
    re.compile(r"""(?i)["'](authorization|x-api-key)["']\s*\)?\s*(in|==|\.startswith)"""),
]
TS_AUTH = [
    re.compile(r"\b(requireBearerAuth|mcpAuthRouter|ProxyOAuthServerProvider|OAuthServerProvider|"
               r"OAuthTokenVerifier|verifyAccessToken|verifyToken|authenticate)\b"),
    re.compile(r"(?i)\b(jsonwebtoken|express-jwt|express-oauth2-jwt-bearer|passport|jose|@clerk|next-auth)\b"),
    re.compile(r"""(?i)(req|request)\.headers(\.authorization|\[\s*["']authorization["']\s*\]|\.get\(\s*["']authorization["'])"""),
    re.compile(r"""(?i)\.header\(\s*["'](authorization|x-api-key)["']\s*\)|["']x-api-key["']"""),
    re.compile(r"""(?i)timingSafeEqual"""),
]

PY_SEC_CALL = re.compile(r"\bTransportSecuritySettings\s*\(")
PY_HOST_OTHER = re.compile(r"\bTrustedHostMiddleware\b")
PY_ORIGIN_OTHER = re.compile(r"""(?i)headers(\.get\(|\[)\s*["']origin["']""")
PY_CORS_WILD = re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']""")
PY_CORS_MW = re.compile(r"\bCORSMiddleware\b")

TS_DNS_FALSE = re.compile(r"\benableDnsRebindingProtection\s*:\s*false\b")
TS_ALLOWED_HOSTS = re.compile(r"\ballowedHosts\b\s*[:=]\s*(\[[^\]]*\]|[A-Za-z_]\w*)")
TS_ALLOWED_ORIGINS = re.compile(r"\ballowedOrigins\b\s*[:=]\s*(\[[^\]]*\]|[A-Za-z_]\w*)")
TS_HOST_HELPER = re.compile(r"\b(hostHeaderValidation|localhostHostValidation|createMcpExpressApp)\b")
TS_ORIGIN_OTHER = re.compile(r"""(?i)(req|request)\.headers(\.origin|\[\s*["']origin["']\s*\]|\.get\(\s*["']origin["'])|\.header\(\s*["']origin["']""")
TS_CORS_WILD = re.compile(
    r"""(?x)\borigin\s*:\s*(["']\*["']|true)|Access-Control-Allow-Origin["']\s*,\s*["']\*["']""")
TS_CORS_CALL = re.compile(r"\bcors\s*\(\s*(\))?")
TS_LISTEN = re.compile(r"\.listen\s*\(")

COMPOSE_PORT = re.compile(r"""^\s*-\s*["']?(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(\d{2,5}):(\d{2,5})(?:/\w+)?["']?\s*$""")


@dataclass
class Loc:
    file: str
    line: int
    text: str = ""


@dataclass
class LangSignals:
    name: str  # "python" | "typescript"
    net: List[Loc] = field(default_factory=list)
    bind_all: List[Loc] = field(default_factory=list)
    auth: List[Loc] = field(default_factory=list)
    sec_disabled: List[Loc] = field(default_factory=list)
    sec_wild: List[Loc] = field(default_factory=list)
    host_allow: List[Loc] = field(default_factory=list)
    origin_allow: List[Loc] = field(default_factory=list)
    sec_empty: List[Loc] = field(default_factory=list)
    cors_wild: List[Loc] = field(default_factory=list)
    explicit_loopback: List[Loc] = field(default_factory=list)
    mcp_files: List[str] = field(default_factory=list)


@dataclass
class InfraSignals:
    net: List[Loc] = field(default_factory=list)
    bind_all: List[Loc] = field(default_factory=list)
    compose_open: List[Loc] = field(default_factory=list)


# ---- helpers ------------------------------------------------------------
def _strip_comment_lines(text: str, lang: str) -> str:
    """Blank out whole-line comments, keeping line numbers stable."""
    marker = "#" if lang == "python" else "//"
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        out.append("" if s.startswith(marker) or (lang == "typescript" and s.startswith("*")) else line)
    return "\n".join(out)


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _call_args(text: str, open_paren_idx: int) -> str:
    """Return the text between the parenthesis at open_paren_idx and its match (string-aware)."""
    depth, i, quote = 0, open_paren_idx, None
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1:i]
        i += 1
    return text[open_paren_idx + 1:]


def _split_top_level(args: str) -> List[str]:
    parts, depth, quote, cur = [], 0, None, []
    i = 0
    while i < len(args):
        ch = args[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(args):
                cur.append(args[i + 1]); i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch; cur.append(ch)
        elif ch in "([{":
            depth += 1; cur.append(ch)
        elif ch in ")]}":
            depth -= 1; cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_all(patterns, text: str, rel: str) -> List[Loc]:
    locs = []
    for p in patterns:
        for m in p.finditer(text):
            locs.append(Loc(rel, _line_of(text, m.start()), m.group(0).strip()[:80]))
    return locs


def _is_empty_list(expr: str) -> bool:
    return re.fullmatch(r"\[\s*\]", expr.strip()) is not None


# ---- file walk ----------------------------------------------------------
def iter_files(root: str, include_tests: bool) -> List[str]:
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not d.endswith(".egg-info")
            and (include_tests or d.lower() not in TEST_DIRS)
        ]
        for fn in filenames:
            out.append(os.path.join(dirpath, fn))
    return sorted(out)


def _classify(path: str) -> Optional[str]:
    base = os.path.basename(path)
    low = base.lower()
    ext = os.path.splitext(low)[1]
    if ext in PY_EXT:
        return "python"
    if ext in TS_EXT and not low.endswith(".d.ts"):
        return "typescript"
    if low.startswith("dockerfile") or low.endswith(".dockerfile"):
        return "infra"
    if low.startswith(("docker-compose", "compose")) and ext in {".yml", ".yaml"}:
        return "compose"
    if low.startswith(".env") or ext == ".env":
        return "infra"
    if ext in CONFIG_EXT and any(k in low for k in ("mcp", "config", "settings", "server")) \
            and low not in {"package.json", "package-lock.json", "tsconfig.json", "pyproject.toml"}:
        return "infra"
    return None


def _read(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


# ---- per-file analysis --------------------------------------------------
def _analyse_python(text: str, rel: str, sig: LangSignals) -> None:
    text = _strip_comment_lines(text, "python")
    if not PY_MCP_MARK.search(text):
        return
    sig.mcp_files.append(rel)
    sig.net += _find_all(PY_NET, text, rel)
    sig.bind_all += _find_all([BIND_ALL_LITERAL], text, rel)
    sig.auth += _find_all(PY_AUTH, text, rel)
    for m in re.finditer(r"""(?i)host\w*["']?\s*[=,:(]\s*["'](127\.0\.0\.1|localhost|::1)["']""", text):
        sig.explicit_loopback.append(Loc(rel, _line_of(text, m.start())))
    # .run(...) / uvicorn.run(...) calls: positional transport, host/port kwargs, or a runtime-chosen transport
    for m in re.finditer(r"\b(\w+)\.run\s*\(|\buvicorn\.(?:run|Config)\s*\(", text):
        args = _split_top_level(_call_args(text, m.end() - 1))
        line = _line_of(text, m.start())
        if m.group(0).startswith("uvicorn"):
            sig.net.append(Loc(rel, line, m.group(0).strip()))
            continue
        first = args[0] if args else ""
        if re.fullmatch(r"""["'](sse|streamable[-_]http|http)["']""", first):
            sig.net.append(Loc(rel, line, f"run({first})"))
        elif any(re.match(r"(host|port)\s*=", a) for a in args) or any(
                re.match(r"transport\s*=\s*(?![\"']stdio)", a) for a in args):
            sig.net.append(Loc(rel, line, "run() with host/port or a runtime-chosen transport"))
    for m in PY_SEC_CALL.finditer(text):
        line = _line_of(text, m.start())
        args = _call_args(text, m.end() - 1)
        flat = re.sub(r"\s+", " ", args)
        if re.search(r"enable_dns_rebinding_protection\s*=\s*False", flat):
            sig.sec_disabled.append(Loc(rel, line))
            continue
        hosts = re.search(r"allowed_hosts\s*=\s*(\[[^\]]*\]|\w+)", flat)
        origins = re.search(r"allowed_origins\s*=\s*(\[[^\]]*\]|\w+)", flat)
        if hosts and not _is_empty_list(hosts.group(1)):
            sig.host_allow.append(Loc(rel, line))
            if re.search(r"""["']\*["']""", hosts.group(1)):
                sig.sec_wild.append(Loc(rel, line, "allowed_hosts contains '*'"))
        if origins and not _is_empty_list(origins.group(1)):
            sig.origin_allow.append(Loc(rel, line))
            if re.search(r"""["']\*["']""", origins.group(1)):
                sig.sec_wild.append(Loc(rel, line, "allowed_origins contains '*'"))
        if not (hosts and not _is_empty_list(hosts.group(1))) or not (origins and not _is_empty_list(origins.group(1))):
            sig.sec_empty.append(Loc(rel, line))
    for m in PY_HOST_OTHER.finditer(text):
        sig.host_allow.append(Loc(rel, _line_of(text, m.start())))
    for m in PY_ORIGIN_OTHER.finditer(text):
        sig.origin_allow.append(Loc(rel, _line_of(text, m.start())))
    if PY_CORS_MW.search(text):
        for m in PY_CORS_WILD.finditer(text):
            sig.cors_wild.append(Loc(rel, _line_of(text, m.start())))


def _analyse_ts(text: str, rel: str, sig: LangSignals) -> None:
    text = _strip_comment_lines(text, "typescript")
    if not TS_MCP_MARK.search(text):
        return
    sig.mcp_files.append(rel)
    sig.net += _find_all(TS_NET, text, rel)
    sig.bind_all += _find_all([BIND_ALL_LITERAL], text, rel)
    sig.auth += _find_all(TS_AUTH, text, rel)
    # listen() calls: an omitted host binds every interface in Node
    for m in TS_LISTEN.finditer(text):
        args = _split_top_level(_call_args(text, m.end() - 1))
        line = _line_of(text, m.start())
        if not args:
            continue
        host = args[1].strip() if len(args) > 1 else None
        if host is None or re.match(r"^(\(|async\b|function\b|\(\s*\)\s*=>|[A-Za-z_]\w*\s*=>)", host):
            sig.bind_all.append(Loc(rel, line, ".listen() with no host (Node binds all interfaces)"))
        elif re.fullmatch(r"""["'](127\.0\.0\.1|localhost|::1)["']""", host):
            sig.explicit_loopback.append(Loc(rel, line))
        # a literal 0.0.0.0 is already caught by BIND_ALL_LITERAL
    for m in re.finditer(r"""\bhost\s*:\s*["'](127\.0\.0\.1|localhost|::1)["']""", text):
        sig.explicit_loopback.append(Loc(rel, _line_of(text, m.start())))
    for m in TS_DNS_FALSE.finditer(text):
        sig.sec_disabled.append(Loc(rel, _line_of(text, m.start())))
    for m in TS_ALLOWED_HOSTS.finditer(text):
        if not _is_empty_list(m.group(1)):
            sig.host_allow.append(Loc(rel, _line_of(text, m.start())))
            if re.search(r"""["']\*["']""", m.group(1)):
                sig.sec_wild.append(Loc(rel, _line_of(text, m.start()), "allowedHosts contains '*'"))
    for m in TS_ALLOWED_ORIGINS.finditer(text):
        if not _is_empty_list(m.group(1)):
            sig.origin_allow.append(Loc(rel, _line_of(text, m.start())))
            if re.search(r"""["']\*["']""", m.group(1)):
                sig.sec_wild.append(Loc(rel, _line_of(text, m.start()), "allowedOrigins contains '*'"))
    for m in TS_HOST_HELPER.finditer(text):
        if m.group(0) == "createMcpExpressApp":
            # the helper only validates Host when bound to loopback; 0.0.0.0 / :: leaves it unprotected
            nxt = text[m.end():m.end() + 1]
            if nxt != "(":  # an import, not a call
                continue
            if BIND_ALL_LITERAL.search(_call_args(text, m.end())):
                continue
        sig.host_allow.append(Loc(rel, _line_of(text, m.start()), m.group(0)))
    for m in TS_ORIGIN_OTHER.finditer(text):
        sig.origin_allow.append(Loc(rel, _line_of(text, m.start())))
    for m in TS_CORS_WILD.finditer(text):
        sig.cors_wild.append(Loc(rel, _line_of(text, m.start())))
    for m in TS_CORS_CALL.finditer(text):
        if m.group(1) is not None:  # cors() with no options => Access-Control-Allow-Origin: *
            sig.cors_wild.append(Loc(rel, _line_of(text, m.start()), "cors() with default options"))


def _analyse_infra(text: str, rel: str, infra: InfraSignals, is_compose: bool) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if INFRA_NET.search(line):
            infra.net.append(Loc(rel, i, s[:80]))
        if INFRA_BIND_ALL.search(line):
            infra.bind_all.append(Loc(rel, i, s[:80]))
        if is_compose:
            m = COMPOSE_PORT.match(line)
            if m and (m.group(1) in (None, "0.0.0.0")):
                infra.compose_open.append(Loc(rel, i, s[:80]))


# ---- evaluation ---------------------------------------------------------
def _first(locs: List[Loc]) -> Tuple[Optional[str], Optional[int]]:
    return (locs[0].file, locs[0].line) if locs else (None, None)


def _evaluate(report: Report, sig: LangSignals, infra: InfraSignals, label: str) -> None:
    fix_auth = rules.FIX_AUTH_PY if sig.name == "python" else rules.FIX_AUTH_TS
    fix_host = rules.FIX_HOST_PY if sig.name == "python" else rules.FIX_HOST_TS
    net = sig.net
    if not net:
        report.add(Finding(
            "PMSC-S000", INFO, f"{label}: no HTTP/SSE/streamable-http transport detected",
            f"MCP server code found in {len(sig.mcp_files)} file(s) but no network transport was detected "
            "(stdio servers are not network-exposed). If the transport is chosen at runtime (CLI flag, "
            "environment variable), run endpoint mode against the running server as well.",
            file=sig.mcp_files[0] if sig.mcp_files else None))
        return

    f0, l0 = _first(net)
    report.add(Finding("PMSC-S000", INFO, f"{label}: network transport in use",
                       f"Detected HTTP/SSE/streamable-http usage ({net[0].text}). Checks below apply.",
                       file=f0, line=l0))
    has_auth = bool(sig.auth)
    bind_all = sig.bind_all + infra.bind_all
    all_ifaces = bool(bind_all)

    # S001 bind address
    if bind_all:
        status = WARN if has_auth else FAIL
        b = bind_all[0]
        report.add(Finding(
            "PMSC-S001", status, f"{label}: binds to all network interfaces (0.0.0.0 / ::)",
            f"{b.text or 'bind-all address'} makes the server reachable from every network the host is on"
            + (". Authentication was detected, so this is a warning." if has_auth
               else ", and no authentication was detected, so anyone who can reach the port can use it."),
            rules.FIX_BIND, b.file, b.line))
    elif sig.explicit_loopback:
        b = sig.explicit_loopback[0]
        report.add(Finding("PMSC-S001", PASS, f"{label}: binds to loopback only", "", file=b.file, line=b.line))
    else:
        report.add(Finding(
            "PMSC-S001", INFO, f"{label}: bind address not set explicitly in code",
            "No explicit host found. Defaults vary by SDK version and framework; check the effective bind "
            "address with endpoint mode or `ss -ltnp`.", file=f0, line=l0))

    # S002 compose published ports
    if infra.compose_open:
        c = infra.compose_open[0]
        report.add(Finding(
            "PMSC-S002", WARN, f"{label}: Docker Compose publishes a port on all host interfaces",
            f"`{c.text}` exposes the container port on every host interface.", rules.FIX_COMPOSE, c.file, c.line))

    # S010 authentication
    if has_auth:
        a = sig.auth[0]
        report.add(Finding("PMSC-S010", PASS, f"{label}: authentication logic detected",
                           f"Found `{a.text}`. This is a heuristic: confirm it is applied to the MCP route.",
                           file=a.file, line=a.line))
    else:
        report.add(Finding(
            "PMSC-S010", FAIL, f"{label}: no authentication detected on the HTTP transport",
            "Nothing that looks like token / API-key / OAuth verification was found. If authentication is "
            "enforced by a reverse proxy or gateway in front of this process, confirm that and the proxy "
            "must be the only way in.", fix_auth, f0, l0))

    # S003/S004 Host and Origin allowlisting
    if sig.sec_disabled:
        d = sig.sec_disabled[0]
        report.add(Finding(
            "PMSC-S003", FAIL, f"{label}: DNS-rebinding / Host+Origin protection explicitly disabled",
            "The SDK's DNS-rebinding protection is turned off. A malicious web page can then reach this server "
            "through the operator's browser.", fix_host, d.file, d.line))
    else:
        if sig.host_allow:
            h = sig.host_allow[0]
            report.add(Finding("PMSC-S003", PASS, f"{label}: Host header allowlisting configured",
                               file=h.file, line=h.line))
        else:
            status = FAIL if all_ifaces else WARN
            why = ("The server binds all interfaces and no Host allowlist was found."
                   if all_ifaces else
                   "No Host allowlist was found in code. Recent SDKs auto-enable protection only when bound to "
                   "localhost with no custom settings; older versions and custom hosts are unprotected. "
                   "Configure it explicitly.")
            report.add(Finding("PMSC-S003", status, f"{label}: no Host header allowlisting detected",
                               why, fix_host, f0, l0))
        if sig.origin_allow:
            o = sig.origin_allow[0]
            report.add(Finding("PMSC-S004", PASS, f"{label}: Origin header allowlisting configured",
                               file=o.file, line=o.line))
        else:
            status = FAIL if all_ifaces else WARN
            report.add(Finding(
                "PMSC-S004", status, f"{label}: no Origin header allowlisting detected",
                "Without an Origin check, any web page the operator visits can send requests to the server "
                "from their browser.", fix_host, f0, l0))
        for w in sig.sec_wild[:1]:
            report.add(Finding("PMSC-S003", FAIL, f"{label}: wildcard in Host/Origin allowlist",
                               f"{w.text}. A wildcard defeats the allowlist.", fix_host, w.file, w.line))
        if sig.sec_empty and (sig.host_allow or sig.origin_allow) and not sig.sec_wild:
            e = sig.sec_empty[0]
            report.add(Finding(
                "PMSC-S003", WARN, f"{label}: TransportSecuritySettings sets only one of allowed_hosts / allowed_origins",
                "Set both so Host and Origin are each checked explicitly.", fix_host, e.file, e.line))

    # S005 CORS wildcard
    if sig.cors_wild:
        c = sig.cors_wild[0]
        report.add(Finding(
            "PMSC-S005", WARN if has_auth else FAIL, f"{label}: wildcard CORS policy",
            "A wildcard Access-Control-Allow-Origin lets any web page read responses from this endpoint"
            + ("." if has_auth else " and no authentication was detected."),
            rules.FIX_CORS, c.file, c.line))


def scan(path: str, include_tests: bool = False) -> Report:
    path = os.path.abspath(path)
    report = Report(mode="static", target=path)
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    root = path if os.path.isdir(path) else os.path.dirname(path)
    files = iter_files(path, include_tests)
    py, ts = LangSignals("python"), LangSignals("typescript")
    infra = InfraSignals()
    scanned = 0
    for f in files:
        kind = _classify(f)
        if not kind:
            continue
        text = _read(f)
        if text is None:
            continue
        scanned += 1
        rel = os.path.relpath(f, root) if os.path.isdir(path) else os.path.basename(f)
        if kind == "python":
            _analyse_python(text, rel, py)
        elif kind == "typescript":
            _analyse_ts(text, rel, ts)
        else:
            _analyse_infra(text, rel, infra, is_compose=(kind == "compose"))
    report.notes.append(f"Scanned {scanned} relevant file(s). Static analysis is heuristic: confirm each finding "
                        "by hand, and use endpoint mode against the running server for ground truth.")
    if not include_tests:
        report.notes.append("Test/fixture directories were skipped (use --include-tests to scan them).")

    found_any = False
    for sig, label in ((py, "Python"), (ts, "TypeScript/JavaScript")):
        if sig.mcp_files:
            found_any = True
            _evaluate(report, sig, infra, label)
    if not found_any:
        if infra.net or infra.bind_all or infra.compose_open:
            report.add(Finding(
                "PMSC-S000", WARN, "Deployment config suggests a network MCP server but no server code was found here",
                "Infrastructure files mention a network transport or a 0.0.0.0 bind, but no Python/TypeScript MCP "
                "server source was found in this path. Point the tool at the project root.",
                file=(infra.net or infra.bind_all or infra.compose_open)[0].file))
        else:
            report.add(Finding(
                "PMSC-S000", INFO, "No MCP server code found",
                "Nothing to assess: no Python (mcp / FastMCP) or TypeScript (@modelcontextprotocol/sdk) server "
                "code was detected in this path."))
    return report
