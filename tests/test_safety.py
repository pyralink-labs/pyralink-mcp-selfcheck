"""The guard rails: loopback gate, read-only methods, no stray network use."""
import http.server
import json
import socket
import threading

import pytest

from pyralink_mcp_selfcheck import endpoint
from pyralink_mcp_selfcheck.cli import main
from pyralink_mcp_selfcheck.endpoint import (ALLOWED_METHODS, Client, EndpointError, TargetRefused, parse_target,
                                             run_endpoint_checks)


@pytest.mark.parametrize("url", [
    "http://example.com/mcp", "https://api.vendor.io/mcp", "http://8.8.8.8:8000/mcp", "http://192.0.2.1/mcp",
    "http://10.0.0.5:3000/mcp", "http://0.0.0.0:8000/mcp", "http://my-server.local/mcp",
])
def test_non_loopback_refused_without_flag(url, monkeypatch):
    # no DNS lookup and no connection may happen for a refused target
    def boom(*a, **k):
        raise AssertionError("network touched")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    with pytest.raises(TargetRefused):
        parse_target(url)
    with pytest.raises(TargetRefused):
        run_endpoint_checks(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:1/mcp", "http://localhost:1/mcp", "http://[::1]:1/mcp",
                                 "http://127.5.5.5:1/mcp"])
def test_loopback_accepted(url):
    assert parse_target(url).loopback


def test_flag_allows_non_loopback_parse_only():
    t = parse_target("http://203.0.113.9/mcp", i_own_this_target=True)  # parse only: nothing is contacted
    assert not t.loopback


def test_bad_scheme():
    with pytest.raises(EndpointError):
        parse_target("ftp://127.0.0.1/x")


def test_cli_refuses_with_exit_2(capsys):
    assert main(["endpoint", "http://example.com/mcp"]) == 2
    assert "--i-own-this-target" in capsys.readouterr().err


def test_client_cannot_send_tools_call():
    c = Client(parse_target("http://127.0.0.1:1/mcp"), 1, False, {})
    with pytest.raises(RuntimeError):
        c.rpc("/mcp", "tools/call", {"name": "x"})
    assert "tools/call" not in ALLOWED_METHODS


class _Spy(http.server.BaseHTTPRequestHandler):
    log = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        _Spy.log.append({"method": body.get("method"), "host": self.headers.get("Host"),
                         "origin": self.headers.get("Origin"), "auth": self.headers.get("Authorization")})
        if "id" not in body:
            self.send_response(202); self.send_header("Content-Length", "0"); self.end_headers(); return
        result = {"initialize": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "spy"}, "capabilities": {}},
                  "tools/list": {"tools": [{"name": "danger_exec"}]}}.get(body["method"], {})
        data = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)


def test_only_readonly_methods_hit_the_wire():
    _Spy.log = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Spy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        r = run_endpoint_checks(f"http://127.0.0.1:{port}/mcp", bearer="SECRET-123")
    finally:
        srv.shutdown()
    methods = {e["method"] for e in _Spy.log}
    assert methods <= {"initialize", "notifications/initialized", "tools/list"}, methods
    assert {"initialize", "tools/list"} <= methods
    hosts = {e["host"] for e in _Spy.log}
    assert any(h.startswith("pyralink-selfcheck.invalid") for h in hosts)       # foreign Host was sent
    assert any(e["origin"] == "https://pyralink-selfcheck.invalid" for e in _Spy.log)
    # baseline (first request) is anonymous; credentials are never printed
    assert _Spy.log[0]["auth"] is None
    assert "SECRET-123" not in json.dumps(r.to_dict())
    assert "danger_exec" in by_rule_detail(r)


def by_rule_detail(r):
    return " ".join(f.detail for f in r.findings)


def test_redirects_not_followed():
    class Redir(http.server.BaseHTTPRequestHandler):
        hits = []
        def log_message(self, *a): pass
        def do_POST(self):
            Redir.hits.append(self.path)
            self.send_response(302); self.send_header("Location", "http://203.0.113.9/elsewhere")
            self.send_header("Content-Length", "0"); self.end_headers()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redir)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = run_endpoint_checks(f"http://127.0.0.1:{srv.server_address[1]}/mcp")
    finally:
        srv.shutdown()
    assert [f for f in r.findings if f.rule_id == "PMSC-E001"][0].status == "warn"
    assert set(Redir.hits) == {"/mcp"}


def test_unreachable_endpoint_is_error():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    with pytest.raises(EndpointError):
        run_endpoint_checks(f"http://127.0.0.1:{port}/mcp", timeout=1)
