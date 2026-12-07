"""Mode 2: black-box check of ONE endpoint you operate.

Safety properties (enforced in code, covered by tests):
  * The target must be loopback (localhost / 127.0.0.0/8 / ::1) unless the caller passes
    i_own_this_target=True. Hostnames are resolved and every address must be loopback.
  * Only MCP protocol requests: `initialize`, the spec-required `notifications/initialized`
    handshake notification, and `tools/list`. `tools/call` and every other method is never sent.
  * Redirects are never followed. Response bodies are size-capped. Header values you supply
    (credentials) are never printed.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urljoin

from . import __version__, rules
from .models import FAIL, INFO, PASS, WARN, Finding, Report

FOREIGN_HOST = "pyralink-selfcheck.invalid"  # reserved TLD: never resolves anywhere
FOREIGN_ORIGIN = "https://pyralink-selfcheck.invalid"
PROTOCOL_VERSION = "2025-03-26"
MAX_BODY = 512 * 1024
ALLOWED_METHODS = frozenset({"initialize", "notifications/initialized", "tools/list"})
USER_AGENT = f"pyralink-mcp-selfcheck/{__version__} (+https://pyralink.co.uk; defensive self-check)"
SENSITIVE_NAME_HINTS = ("exec", "shell", "command", "run_", "eval", "write", "delete", "remove", "sql",
                        "query", "file", "upload", "deploy", "secret", "token", "admin")


class TargetRefused(Exception):
    """Raised when the target is not loopback and ownership was not asserted."""


class EndpointError(Exception):
    """Raised when the target cannot be reached / parsed at all."""


# ---------------------------------------------------------------- target gate
def host_is_loopback(host: str) -> bool:
    host = host.strip("[]")
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    # Only 'localhost' names are resolved; any other hostname is treated as non-loopback WITHOUT a DNS
    # lookup (use the IP address, or --i-own-this-target for a name you own).
    if host.lower() != "localhost" and not host.lower().endswith(".localhost"):
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0].split("%")[0] for i in infos}
    return bool(addrs) and all(ipaddress.ip_address(a).is_loopback for a in addrs)


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    loopback: bool

    @property
    def netloc(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return h if self.port == default else f"{h}:{self.port}"


def parse_target(url: str, i_own_this_target: bool = False) -> Target:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise EndpointError("URL must be http:// or https:// with a host, e.g. http://127.0.0.1:8000/mcp")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    loop = host_is_loopback(host)
    if not loop and not i_own_this_target:
        raise TargetRefused(
            f"Refusing to contact non-loopback target '{host}'. This tool only probes localhost / 127.0.0.1 / ::1 "
            "by default. If (and only if) you own or are explicitly authorised to test this server, re-run with "
            "--i-own-this-target.")
    return Target(url, parts.scheme, host, port, path, loop)


# ---------------------------------------------------------------- HTTP layer
@dataclass
class Resp:
    status: int
    headers: Dict[str, str]
    body: bytes
    rpc: Optional[dict] = None
    error: Optional[str] = None


def _conn(t: Target, timeout: float, insecure_tls: bool):
    if t.scheme == "https":
        ctx = ssl._create_unverified_context() if insecure_tls else ssl.create_default_context()
        return http.client.HTTPSConnection(t.host, t.port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(t.host, t.port, timeout=timeout)


def _send(conn, method: str, path: str, headers: Dict[str, str], body: Optional[bytes]):
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    if body is not None:
        conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body)
    return conn.getresponse()


def _parse_sse_json(line: bytes, want_id=None) -> Optional[dict]:
    if not line.startswith(b"data:"):
        return None
    try:
        obj = json.loads(line[5:].strip())
    except ValueError:
        return None
    if isinstance(obj, dict) and ("result" in obj or "error" in obj) and (want_id is None or obj.get("id") == want_id):
        return obj
    return None


def _read_rpc(resp, want_id, deadline: float) -> Tuple[bytes, Optional[dict]]:
    ctype = (resp.getheader("Content-Type") or "").lower()
    if "text/event-stream" in ctype:
        buf = b""
        while time.time() < deadline and len(buf) < MAX_BODY:
            line = resp.readline(65536)
            if not line:
                break
            buf += line
            obj = _parse_sse_json(line.strip(), want_id)
            if obj:
                return buf, obj
        return buf, None
    body = resp.read(MAX_BODY)
    try:
        obj = json.loads(body)
        if isinstance(obj, list):  # JSON-RPC batch
            obj = next((o for o in obj if isinstance(o, dict) and o.get("id") == want_id), None)
        if isinstance(obj, dict) and ("result" in obj or "error" in obj):
            return body, obj
    except ValueError:
        pass
    return body, None


class Client:
    def __init__(self, target: Target, timeout: float, insecure_tls: bool, creds: Dict[str, str]):
        self.t, self.timeout, self.insecure = target, timeout, insecure_tls
        self.creds = creds
        self.sent_methods: List[str] = []  # audit trail, asserted in tests
        self._id = 0

    def _base_headers(self, host: Optional[str], origin: Optional[str], use_creds: bool) -> Dict[str, str]:
        h = {"Host": host or self.t.netloc, "User-Agent": USER_AGENT}
        if origin:
            h["Origin"] = origin
        if use_creds:
            h.update(self.creds)
        return h

    def rpc(self, url_path: str, method: str, params: Optional[dict] = None, *, notification: bool = False,
            host=None, origin=None, use_creds=False, extra: Optional[Dict[str, str]] = None) -> Resp:
        if method not in ALLOWED_METHODS:  # hard guard: never send anything else
            raise RuntimeError(f"method not permitted by self-check: {method}")
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        rid = None
        if not notification:
            self._id += 1
            rid = self._id
            msg["id"] = rid
        body = json.dumps(msg).encode()
        headers = self._base_headers(host, origin, use_creds)
        headers.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        if extra:
            headers.update(extra)
        self.sent_methods.append(method)
        conn = _conn(self.t, self.timeout, self.insecure)
        try:
            resp = _send(conn, "POST", url_path, headers, body)
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if notification or resp.status >= 300 or resp.status == 202:
                data = resp.read(MAX_BODY)
                return Resp(resp.status, hdrs, data)
            data, obj = _read_rpc(resp, rid, time.time() + self.timeout)
            return Resp(resp.status, hdrs, data, obj)
        except (OSError, http.client.HTTPException) as e:
            return Resp(0, {}, b"", error=f"{type(e).__name__}: {e}")
        finally:
            conn.close()


def _is_init_ok(r: Resp) -> bool:
    return r.status == 200 and isinstance(r.rpc, dict) and isinstance(r.rpc.get("result"), dict) \
        and ("protocolVersion" in r.rpc["result"] or "serverInfo" in r.rpc["result"])


INIT_PARAMS = {
    "protocolVersion": PROTOCOL_VERSION,
    "capabilities": {},
    "clientInfo": {"name": "pyralink-mcp-selfcheck", "version": __version__},
}


class SSESession:
    """Legacy HTTP+SSE transport: GET opens the stream, server announces a POST endpoint."""

    def __init__(self, client: Client, host=None, origin=None, use_creds=False):
        self.c, self.host, self.origin, self.use_creds = client, host, origin, use_creds
        self.conn = None
        self.resp = None
        self.status = 0
        self.error = None
        self.endpoint: Optional[str] = None
        self.headers: Dict[str, str] = {}

    def open(self) -> "SSESession":
        h = self.c._base_headers(self.host, self.origin, self.use_creds)
        h["Accept"] = "text/event-stream"
        self.conn = _conn(self.c.t, self.c.timeout, self.c.insecure)
        try:
            self.resp = _send(self.conn, "GET", self.c.t.path, h, None)
            self.status = self.resp.status
            self.headers = {k.lower(): v for k, v in self.resp.getheaders()}
            if self.status == 200 and "text/event-stream" in self.headers.get("content-type", "").lower():
                deadline = time.time() + self.c.timeout
                event = None
                while time.time() < deadline:
                    line = self.resp.readline(65536)
                    if not line:
                        break
                    line = line.strip()
                    if line.startswith(b"event:"):
                        event = line[6:].strip()
                    elif line.startswith(b"data:") and event == b"endpoint":
                        self.endpoint = line[5:].strip().decode()
                        break
            else:
                self.resp.read(MAX_BODY)
        except (OSError, http.client.HTTPException) as e:
            self.error = f"{type(e).__name__}: {e}"
        return self

    @property
    def opened(self) -> bool:
        return self.status == 200 and self.endpoint is not None

    def close(self):
        if self.conn:
            self.conn.close()

    def call(self, method: str, params=None, notification=False) -> Optional[dict]:
        post_path = urljoin(self.c.t.url, self.endpoint)
        sp = urlsplit(post_path)
        path = sp.path + (("?" + sp.query) if sp.query else "")
        r = self.c.rpc(path, method, params, notification=notification, host=self.host,
                       origin=self.origin, use_creds=self.use_creds)
        if notification:
            return None
        if r.status not in (200, 202):
            return None
        if r.rpc:
            return r.rpc
        want = self.c._id
        deadline = time.time() + self.c.timeout
        while time.time() < deadline:
            line = self.resp.readline(65536)
            if not line:
                break
            obj = _parse_sse_json(line.strip(), want)
            if obj:
                return obj
        return None


# ---------------------------------------------------------------- the checks
def _creds_from(headers: List[str], bearer: Optional[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for h in headers:
        if ":" not in h:
            raise EndpointError("--header must look like 'Name: value'")
        k, v = h.split(":", 1)
        out[k.strip()] = v.strip()
    if bearer:
        out["Authorization"] = f"Bearer {bearer}"
    return out


def run_endpoint_checks(url: str, *, headers: Optional[List[str]] = None, bearer: Optional[str] = None,
                        transport: str = "auto", timeout: float = 8.0, i_own_this_target: bool = False,
                        insecure_tls: bool = False, strict: bool = False,
                        client_out: Optional[list] = None) -> Report:
    target = parse_target(url, i_own_this_target)
    creds = _creds_from(headers or [], bearer)
    client = Client(target, timeout, insecure_tls, creds)
    if client_out is not None:
        client_out.append(client)
    if transport == "auto":
        transport = "sse" if target.path.split("?")[0].rstrip("/").endswith("/sse") else "streamable-http"
    report = Report(mode="endpoint", target=target.url)
    if not target.loopback:
        report.notes.append("Non-loopback target probed because --i-own-this-target was passed. Only probe "
                            "servers you own or are explicitly authorised to test.")
    report.notes.append(
        f"Transport: {transport}. Requests sent are limited to initialize, the spec-required "
        "notifications/initialized handshake, and tools/list. No tool is ever called.")
    have_creds = bool(creds)
    unauth_status = FAIL if (strict or not target.loopback) else WARN

    # -------- baseline: initialize WITHOUT credentials
    if transport == "sse":
        base = SSESession(client).open()
        reach_err = base.error or (None if base.status else "no response")
        if reach_err:
            base.close()
            raise EndpointError(f"Could not reach {target.url}: {reach_err}")
        if base.status in (401, 403):
            kind = "auth"
        elif base.opened:
            kind = "ok"
        else:
            kind = "other"
        base_detail = f"HTTP {base.status}"
        init_rpc = None
        if kind == "ok":
            init_rpc = base.call("initialize", INIT_PARAMS)
            if init_rpc and "result" in init_rpc:
                base_detail += ", initialize succeeded over the SSE session"
    else:
        r = client.rpc(target.path, "initialize", INIT_PARAMS)
        if r.status == 0:
            raise EndpointError(f"Could not reach {target.url}: {r.error}")
        base = r
        if _is_init_ok(r):
            kind = "ok"
        elif r.status in (401, 403):
            kind = "auth"
        else:
            kind = "other"
        base_detail = f"HTTP {r.status}"
        init_rpc = r.rpc

    if kind == "ok":
        report.add(Finding(
            "PMSC-E001", unauth_status, "initialize succeeded without credentials",
            f"The server completed an MCP initialize handshake for an anonymous caller ({base_detail}). "
            + ("It is on loopback, so this is a warning (anyone or anything on this machine, or any web page via "
               "DNS-rebinding, can use it); on a network-reachable server it is a failure."
               if target.loopback and not strict else
               "Anyone who can reach this endpoint can use it."),
            rules.FIX_ENDPOINT_AUTH))
    elif kind == "auth":
        www = (base.headers.get("www-authenticate") if hasattr(base, "headers") else None)
        report.add(Finding("PMSC-E001", PASS, "initialize is rejected without credentials",
                           f"Anonymous initialize got {base_detail}"
                           + (" with a WWW-Authenticate header." if www else ".")))
    else:
        report.add(Finding(
            "PMSC-E001", WARN, "Could not determine whether authentication is required",
            f"Anonymous initialize returned {base_detail}, which is neither a successful handshake nor a "
            "401/403. Check the URL path and --transport (streamable-http usually /mcp, legacy SSE usually /sse).",
            "Confirm the endpoint URL, then re-run."))
    if transport == "sse":
        base.close()

    # -------- decide how to authenticate the remaining probes
    use_creds = False
    if kind == "auth" and have_creds:
        use_creds = True
    elif kind == "auth" and not have_creds:
        pass
    elif kind == "ok" and have_creds:
        use_creds = False  # anonymous works anyway; keep probes anonymous

    can_probe_headers = kind == "ok" or (kind == "auth" and have_creds)
    if kind == "auth" and have_creds:
        if transport == "sse":
            s = SSESession(client, use_creds=True).open()
            ok = s.opened
            s.close()
        else:
            rr = client.rpc(target.path, "initialize", INIT_PARAMS, use_creds=True)
            ok = _is_init_ok(rr)
        if ok:
            report.add(Finding("PMSC-E000", INFO, "Supplied credentials were accepted",
                               "Host/Origin probes below are made with your credentials so the auth layer does not "
                               "mask them. Header values are never printed."))
        else:
            report.add(Finding("PMSC-E000", WARN, "Supplied credentials were not accepted",
                               "Host/Origin and tools/list could not be evaluated. Check the token and header name."))
            can_probe_headers = False

    # -------- foreign Host / foreign Origin
    def probe(label_host, label_origin) -> Tuple[str, str]:
        """Return ('accepted'|'rejected'|'unknown', detail)."""
        if transport == "sse":
            s = SSESession(client, host=label_host, origin=label_origin, use_creds=use_creds).open()
            s.close()
            if s.error and not s.status:
                return "unknown", s.error
            if s.opened:
                return "accepted", f"HTTP {s.status}, SSE stream opened"
            return "rejected", f"HTTP {s.status}"
        rr = client.rpc(target.path, "initialize", INIT_PARAMS, host=label_host, origin=label_origin,
                        use_creds=use_creds)
        if rr.status == 0:
            return "unknown", rr.error or "no response"
        if _is_init_ok(rr):
            return "accepted", f"HTTP {rr.status}, initialize succeeded"
        return "rejected", f"HTTP {rr.status}"

    host_tests = (
        ("PMSC-E002", "foreign Host header", FOREIGN_HOST + ("" if target.port in (80, 443) else f":{target.port}"), None,
         rules.FIX_ENDPOINT_HOST,
         "A request claiming Host: {h} was served. That is the hallmark of a server open to DNS-rebinding."),
        ("PMSC-E003", "foreign Origin header", None, FOREIGN_ORIGIN, rules.FIX_ENDPOINT_ORIGIN,
         "A request with Origin: {o} was served. A web page on any site could drive this server via the visitor's browser."),
    )
    for rid, name, h, o, fix, why in host_tests:
        if not can_probe_headers:
            report.add(Finding(
                rid, INFO, f"{name}: not evaluated",
                "Authentication responded first, so this probe would only show the auth layer. Re-run with "
                "--bearer-env VAR (or --header) supplying a valid test credential to check it."
                if kind == "auth" else "Skipped because the base handshake did not succeed.", ))
            continue
        verdict, detail = probe(h, o)
        if verdict == "accepted":
            report.add(Finding(rid, FAIL, f"{name} was accepted", why.format(h=h, o=o) + f" ({detail})", fix))
        elif verdict == "rejected":
            report.add(Finding(rid, PASS, f"{name} was rejected", f"Server answered {detail}."))
        else:
            report.add(Finding(rid, WARN, f"{name}: inconclusive", detail, "Re-run; check the server is up."))

    # -------- tools/list (read-only)
    if can_probe_headers:
        names: List[str] = []
        tl = None
        try:
            if transport == "sse":
                s = SSESession(client, use_creds=use_creds).open()
                if s.opened and s.call("initialize", INIT_PARAMS):
                    s.call("notifications/initialized", notification=True)
                    tl = s.call("tools/list", {})
                s.close()
            else:
                ri = client.rpc(target.path, "initialize", INIT_PARAMS, use_creds=use_creds)
                if _is_init_ok(ri):
                    extra = {"MCP-Protocol-Version": ri.rpc["result"].get("protocolVersion", PROTOCOL_VERSION)}
                    if "mcp-session-id" in ri.headers:
                        extra["Mcp-Session-Id"] = ri.headers["mcp-session-id"]
                    client.rpc(target.path, "notifications/initialized", notification=True,
                               use_creds=use_creds, extra=extra)
                    rt = client.rpc(target.path, "tools/list", {}, use_creds=use_creds, extra=extra)
                    tl = rt.rpc
        except (OSError, http.client.HTTPException):
            tl = None
        if tl and isinstance(tl.get("result"), dict):
            tools = tl["result"].get("tools") or []
            names = [str(t.get("name")) for t in tools if isinstance(t, dict)]
            risky = [n for n in names if any(k in n.lower() for k in SENSITIVE_NAME_HINTS)]
            shown = ", ".join(names[:15]) + (" ..." if len(names) > 15 else "")
            detail = f"{len(names)} tool(s) listed: {shown or '(none)'}. Tools were NOT called."
            if risky:
                detail += f" Names suggesting sensitive capability: {', '.join(risky[:10])}."
            if kind == "ok":
                report.add(Finding(
                    "PMSC-E004", unauth_status if names else INFO,
                    "tools/list is available to anonymous callers",
                    detail + " Anonymous callers can see (and, if unauthenticated, call) these tools.",
                    rules.FIX_ENDPOINT_AUTH))
            else:
                report.add(Finding("PMSC-E004", INFO, "tools/list works with your credentials", detail))
        else:
            report.add(Finding("PMSC-E004", INFO, "tools/list not completed",
                               "The server did not return a tool list for this session (it may need a different "
                               "handshake). This does not indicate a problem by itself."))
    else:
        report.add(Finding("PMSC-E004", INFO, "tools/list: not evaluated",
                           "Skipped because no authenticated or anonymous session was available."))
    return report
