"""Fixtures: start the two demo MCP servers on 127.0.0.1 ONLY (random free ports)."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).parent
DEMOS = HERE / "demo_servers"
FIXTURES = HERE / "fixtures"
TOKEN = "test-only-token-not-a-secret"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port: int, timeout: float = 20.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"demo server on {port} did not start")


@pytest.fixture(scope="session")
def mcp_sdk():
    pytest.importorskip("mcp.server.mcpserver", reason="demo servers need the mcp 2.x SDK (pip install '.[test]')")


def _start(script: str, transport: str, mcp_sdk):
    port = _free_port()
    env = dict(os.environ, DEMO_HOST="127.0.0.1", DEMO_PORT=str(port), DEMO_TRANSPORT=transport, DEMO_TOKEN=TOKEN)
    proc = subprocess.Popen([sys.executable, str(DEMOS / script)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait(port)
    except Exception:
        proc.kill()
        raise
    return proc, port


@pytest.fixture(scope="session", params=["streamable-http", "sse"])
def insecure_demo(request, mcp_sdk):
    proc, port = _start("insecure_server.py", request.param, mcp_sdk)
    path = "/mcp" if request.param == "streamable-http" else "/sse"
    yield f"http://127.0.0.1:{port}{path}"
    proc.kill()


@pytest.fixture(scope="session", params=["streamable-http", "sse"])
def hardened_demo(request, mcp_sdk):
    proc, port = _start("hardened_server.py", request.param, mcp_sdk)
    path = "/mcp" if request.param == "streamable-http" else "/sse"
    yield f"http://127.0.0.1:{port}{path}"
    proc.kill()


@pytest.fixture
def token():
    return TOKEN
