"""Mode 1 against fixtures and the demo servers' source."""
import pytest

from pyralink_mcp_selfcheck.static import scan

from conftest import DEMOS, FIXTURES


def statuses(report):
    out = {}
    for f in report.findings:
        out.setdefault(f.rule_id, []).append(f.status)
    return out


def test_insecure_demo_source_flagged():
    r = scan(str(DEMOS / "insecure_server.py"))
    s = statuses(r)
    assert s["PMSC-S001"] == ["fail"]          # 0.0.0.0 default
    assert s["PMSC-S003"] == ["fail"]          # rebinding protection explicitly disabled
    assert s["PMSC-S010"] == ["fail"]          # no auth
    assert r.overall() == "fail"
    assert all(f.fix for f in r.findings if f.status == "fail")  # fix guidance on every failure


def test_hardened_demo_source_passes():
    r = scan(str(DEMOS / "hardened_server.py"))
    s = statuses(r)
    assert s["PMSC-S001"] == ["pass"]
    assert s["PMSC-S003"] == ["pass"] and s["PMSC-S004"] == ["pass"]
    assert s["PMSC-S010"] == ["pass"]
    assert r.overall() == "pass"


def test_whole_demo_directory_scans_both():
    r = scan(str(DEMOS))
    assert r.overall() == "fail"
    files = {f.file for f in r.findings if f.file}
    assert {"insecure_server.py", "hardened_server.py"} <= files


@pytest.mark.parametrize("name,expect_overall,expect", [
    ("py_v1_insecure", "fail", {"PMSC-S001": "fail", "PMSC-S003": "fail", "PMSC-S004": "fail", "PMSC-S010": "fail"}),
    ("py_v1_loopback_default", "fail", {"PMSC-S003": "warn", "PMSC-S004": "warn", "PMSC-S010": "fail"}),
    ("py_v1_hardened", "pass", {"PMSC-S001": "pass", "PMSC-S003": "pass", "PMSC-S004": "pass", "PMSC-S010": "pass"}),
    ("ts_insecure", "fail", {"PMSC-S001": "fail", "PMSC-S003": "fail", "PMSC-S005": "fail", "PMSC-S010": "fail"}),
    ("ts_hardened", "pass", {"PMSC-S001": "pass", "PMSC-S003": "pass", "PMSC-S004": "pass", "PMSC-S010": "pass"}),
    ("ts_createapp", "fail", {"PMSC-S001": "fail", "PMSC-S003": "fail", "PMSC-S010": "fail"}),
    ("compose_open", "fail", {"PMSC-S002": "warn", "PMSC-S001": "fail"}),
    ("stdio_only", "pass", {"PMSC-S000": "info"}),
])
def test_fixture_matrix(name, expect_overall, expect):
    r = scan(str(FIXTURES / name), include_tests=True)
    s = statuses(r)
    for rule, status in expect.items():
        assert status in s.get(rule, []), (name, rule, s)
    assert r.overall() == expect_overall


def test_test_dirs_skipped_by_default(tmp_path):
    d = tmp_path / "tests"
    d.mkdir()
    (d / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\nm = FastMCP('x', host='0.0.0.0')\nm.run(transport='sse')\n")
    assert scan(str(tmp_path)).overall() == "pass"                     # nothing to assess
    assert scan(str(tmp_path), include_tests=True).overall() == "fail"


def test_comments_are_ignored(tmp_path):
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n# host='0.0.0.0' is bad\nm = FastMCP('x')\nm.run()\n")
    r = scan(str(tmp_path))
    assert not [f for f in r.findings if f.rule_id == "PMSC-S001"]


def test_empty_dir(tmp_path):
    r = scan(str(tmp_path))
    assert r.findings[0].status == "info"
