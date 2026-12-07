"""Mode 2 against the demo servers, loopback only."""
import pytest

from pyralink_mcp_selfcheck.endpoint import ALLOWED_METHODS, run_endpoint_checks


def by_rule(report):
    return {f.rule_id: f for f in report.findings}


def test_insecure_demo(insecure_demo):
    sink = []
    r = run_endpoint_checks(insecure_demo, client_out=sink)
    f = by_rule(r)
    assert f["PMSC-E001"].status == "warn"        # anonymous initialize OK, loopback => warn
    assert f["PMSC-E002"].status == "fail"        # foreign Host accepted
    assert f["PMSC-E003"].status == "fail"        # foreign Origin accepted
    assert f["PMSC-E004"].status == "warn" and "read_file" in f["PMSC-E004"].detail
    assert "NOT called" in f["PMSC-E004"].detail
    assert r.overall() == "fail"
    assert set(sink[0].sent_methods) <= ALLOWED_METHODS
    assert "tools/call" not in sink[0].sent_methods


def test_insecure_demo_strict_makes_anonymous_a_fail(insecure_demo):
    r = run_endpoint_checks(insecure_demo, strict=True)
    assert by_rule(r)["PMSC-E001"].status == "fail"


def test_hardened_demo_with_token(hardened_demo, token):
    r = run_endpoint_checks(hardened_demo, bearer=token)
    f = by_rule(r)
    assert f["PMSC-E001"].status == "pass"
    assert f["PMSC-E002"].status == "pass"
    assert f["PMSC-E003"].status == "pass"
    assert f["PMSC-E004"].status == "info" and "1 tool" in f["PMSC-E004"].detail
    assert r.overall() == "pass"
    assert token not in str(r.to_dict())            # credentials are never echoed


def test_hardened_demo_without_token_is_not_overclaimed(hardened_demo):
    r = run_endpoint_checks(hardened_demo)
    f = by_rule(r)
    assert f["PMSC-E001"].status == "pass"
    assert f["PMSC-E002"].status == "info" and f["PMSC-E003"].status == "info"   # masked by auth: said so


def test_hardened_demo_wrong_token(hardened_demo):
    r = run_endpoint_checks(hardened_demo, bearer="wrong")
    f = by_rule(r)
    assert f["PMSC-E000"].status == "warn"
    assert f["PMSC-E002"].status == "info"


def test_wrong_path_is_inconclusive_not_a_pass(insecure_demo):
    base = insecure_demo.rsplit("/", 1)[0]
    r = run_endpoint_checks(base + "/nope", transport="streamable-http")
    assert by_rule(r)["PMSC-E001"].status == "warn"
