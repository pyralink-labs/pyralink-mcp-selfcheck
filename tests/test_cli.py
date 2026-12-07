import json
import subprocess
import sys

from pyralink_mcp_selfcheck.cli import main

from conftest import DEMOS, FIXTURES


def test_static_json_and_exit_codes(capsys):
    assert main(["static", str(DEMOS / "insecure_server.py"), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["result"] == "fail" and data["mode"] == "static"
    assert "pyralink.co.uk" in data["footer"] and "security review" in data["footer"]
    assert all(f["fix"] for f in data["findings"] if f["status"] == "fail")
    assert main(["static", str(DEMOS / "hardened_server.py"), "--json"]) == 0
    assert main(["static", str(DEMOS / "insecure_server.py"), "--fail-on", "never"]) == 0
    assert main(["static", str(FIXTURES / "py_v1_loopback_default"), "--include-tests", "--fail-on", "warn"]) == 1


def test_text_report_has_footer_and_fix(capsys):
    main(["static", str(DEMOS / "insecure_server.py"), "--no-colour"])
    out = capsys.readouterr().out
    assert "[FAIL]" in out and "Fix:" in out and "https://pyralink.co.uk" in out
    assert "VAT" not in out


def test_missing_path(capsys):
    assert main(["static", "/definitely/not/here"]) == 2


def test_endpoint_json(insecure_demo, capsys):
    assert main(["endpoint", insecure_demo, "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {f["rule_id"] for f in data["findings"]} >= {"PMSC-E001", "PMSC-E002", "PMSC-E003", "PMSC-E004"}
    assert "pyralink.co.uk" in data["footer"]


def test_hardened_via_bearer_env(hardened_demo, token, monkeypatch, capsys):
    monkeypatch.setenv("T", token)
    assert main(["endpoint", hardened_demo, "--bearer-env", "T"]) == 0
    assert token not in capsys.readouterr().out


def test_python_dash_m():
    p = subprocess.run([sys.executable, "-m", "pyralink_mcp_selfcheck", "--version"], capture_output=True, text=True)
    assert p.returncode == 0 and "0.1.0" in p.stdout
