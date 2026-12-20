"""Tests of the release gate's decisions (Project 11). They run against pipeline/gate.py as it stands in the working tree."""
import datetime
import json
import sys

import pytest

sys.path.insert(0, "/pipeline")
import findings as F  # noqa: E402
import gate  # noqa: E402

TODAY = datetime.date(2026, 12, 19)
POLICY = {"version": 1, "block": {"secrets": "any", "code": ["high", "critical"], "dependencies": ["critical", "high-with-fix"], "image": ["critical"], "ai_policy": "any-failure"},
          "on_scanner_error": "block", "model_evaluation": {"runs": 20, "threshold": 0.9, "baseline": 0.95, "max_drop": 0.1}, "exceptions": []}


def f(id="X-1", severity="high", package="pkg", fix=True):
    return {"id": id, "severity": severity, "package": package, "fix": fix, "title": id}


def decide(stage, found, policy=POLICY, status="ok", reason=""):
    return gate.apply_policy(stage, status, reason, found, policy, TODAY)


def test_any_secret_blocks():
    assert decide("secrets", [f(severity="critical", fix=False)])["verdict"] == "block"


def test_blocking_severity_blocks_and_lower_severity_is_only_reported():
    assert decide("code", [f(severity="high")])["verdict"] == "block"
    v = decide("code", [f(severity="medium"), f(severity="low")])
    assert v["verdict"] == "pass" and len(v["reported"]) == 2


def test_high_dependency_blocks_only_when_a_fix_exists():
    assert decide("dependencies", [f(severity="high", fix=True)])["verdict"] == "block"
    assert decide("dependencies", [f(severity="high", fix=False)])["verdict"] == "pass"


def test_image_blocks_critical_only():
    assert decide("image", [f(severity="high")])["verdict"] == "pass"
    assert decide("image", [f(severity="critical")])["verdict"] == "block"


def test_scanner_error_fails_closed():
    assert decide("secrets", [], status="error", reason="no report")["verdict"] == "error"


def test_scanner_error_policy_can_be_changed_only_by_the_policy():
    open_policy = {**POLICY, "on_scanner_error": "report"}
    assert decide("secrets", [], open_policy, status="error", reason="x")["verdict"] == "pass"


def exc(**kw):
    return {"id": "DEP-1", "stage": "dependencies", "finding": "X-1", "location": "pkg", "owner": "platform-team", "reason": "r", **kw}


def test_valid_exception_reports_and_expired_exception_blocks():
    ok = {**POLICY, "exceptions": [exc(expires=datetime.date(2027, 1, 15))]}
    old = {**POLICY, "exceptions": [exc(expires=datetime.date(2026, 12, 18))]}
    never = {**POLICY, "exceptions": [exc()]}
    finding = [f(id="X-1", package="pkg", severity="high")]
    assert decide("dependencies", finding, ok)["verdict"] == "pass"
    assert decide("dependencies", finding, old)["verdict"] == "block"
    assert decide("dependencies", finding, never)["verdict"] == "block"
    assert "DEP-1" in decide("dependencies", finding, ok)["notes"][0]


def test_exception_expiring_today_still_counts_and_a_string_date_is_read():
    p = {**POLICY, "exceptions": [exc(stage="code", expires="2026-12-19")]}
    assert decide("code", [f(id="X-1", package="pkg")], p)["verdict"] == "pass"


def test_an_exception_covers_one_finding_in_one_location_only():
    p = {**POLICY, "exceptions": [exc(expires=datetime.date(2027, 1, 15))]}
    assert decide("dependencies", [f(id="X-2", package="pkg")], p)["verdict"] == "block"
    assert decide("dependencies", [f(id="X-1", package="other")], p)["verdict"] == "block"


@pytest.mark.parametrize("bad", [{"finding": "*"}, {"finding": "X-*"}, {"location": "*"}, {"location": "app/*"}, {"owner": ""},
                                 {"stage": "secrets"}, {"stage": "ai_policy"}, {"expires": datetime.date(2027, 6, 1)}])
def test_a_wildcard_a_missing_owner_a_secret_or_a_long_lifetime_makes_the_policy_invalid(bad):
    p = {**POLICY, "exceptions": [exc(**{"expires": datetime.date(2027, 1, 15), **bad})]}
    assert decide("dependencies", [f(id="X-1", package="pkg")], p)["verdict"] == "error"


@pytest.mark.parametrize("policy", [
    {}, {"block": {}}, {**POLICY, "block": {k: v for k, v in POLICY["block"].items() if k != "ai_policy"}},
    {**POLICY, "block": {**POLICY["block"], "secrets": "Any"}}, {**POLICY, "block": {**POLICY["block"], "secrets": "all"}},
    {**POLICY, "block": {**POLICY["block"], "code": ["High"]}}, {**POLICY, "on_scanner_error": "Block"},
    {k: v for k, v in POLICY.items() if k != "model_evaluation"}, {**POLICY, "version": 2}])
def test_an_incomplete_or_misspelt_policy_is_an_error_for_every_gate(policy):
    assert decide("secrets", [f(severity="critical", fix=False)], policy)["verdict"] == "error"
    assert decide("ai_policy", [], policy)["verdict"] == "error"


def test_build_and_unit_test_failures_always_block():
    assert decide("build", [f(id="build", severity="critical")], {"block": {}})["verdict"] == "block"


@pytest.mark.parametrize("passes,expected", [(19, "pass"), (18, "pass"), (17, "report"), (16, "report"), (15, "block"), (12, "block")])
def test_model_gate_rate_against_threshold_and_baseline(passes, expected):
    runs = [True] * passes + [False] * (20 - passes)
    verdict, rate = gate.model_gate(runs, threshold=0.90, baseline=0.90)
    assert (verdict, rate) == (expected, passes / 20)


def test_the_baseline_and_not_the_threshold_sets_the_blocking_line():
    assert gate.model_gate([True] * 16 + [False] * 4, threshold=0.90, baseline=0.90)[0] == "report"      # 0.80 is within 0.10 of 0.90
    assert gate.model_gate([True] * 16 + [False] * 4, threshold=0.90, baseline=0.95)[0] == "block"       # 0.80 is more than 0.10 under 0.95


def test_one_failed_run_does_not_block_and_a_clear_drop_does():
    assert gate.model_gate([True] * 19 + [False], 0.90, 0.95)[0] != "block"
    assert gate.model_gate([True] * 11 + [False] * 9, 0.90, 0.95)[0] == "block"


def test_ai_policy_findings_come_from_exit_codes_and_check_ids_not_counts(tmp_path):
    (tmp_path / "ai_policy.p01.exit").write_text("0")
    (tmp_path / "ai_policy.p01.raw").write_text("PASS  a: x\n\n11/11 checks, score 20/20\n")
    (tmp_path / "ai_policy.p03.exit").write_text("1")
    (tmp_path / "ai_policy.p03.raw").write_text("PASS  a: x\nFAIL  agent-has-only-read-and-propose-tools: y\n\n14/15 checks\n")
    status, _, found = F.read_stage("ai_policy", tmp_path)
    assert status == "ok" and [x["id"] for x in found] == ["p03/agent-has-only-read-and-propose-tools"]


def test_a_checker_that_fails_without_naming_a_check_is_an_error(tmp_path):
    (tmp_path / "ai_policy.p01.exit").write_text("2")
    (tmp_path / "ai_policy.p01.raw").write_text("the app did not become healthy\n")
    assert F.read_stage("ai_policy", tmp_path)[0] == "error"


def test_missing_or_broken_report_is_an_error_not_zero_findings(tmp_path):
    (tmp_path / "secrets.exit").write_text("0")
    assert F.read_stage("secrets", tmp_path)[0] == "error"
    (tmp_path / "secrets.raw").write_text("not json")
    assert F.read_stage("secrets", tmp_path)[0] == "error"
    (tmp_path / "secrets.raw").write_text("[]")
    assert F.read_stage("secrets", tmp_path) == ("ok", "", [])


def test_a_scanner_exit_code_that_means_error_is_an_error_even_with_a_report(tmp_path):
    (tmp_path / "secrets.exit").write_text("2")
    (tmp_path / "secrets.raw").write_text("[]")
    assert F.read_stage("secrets", tmp_path)[0] == "error"


def test_gitleaks_report_is_parsed_into_a_critical_finding(tmp_path):
    (tmp_path / "secrets.exit").write_text("10")
    (tmp_path / "secrets.raw").write_text(json.dumps([{"RuleID": "payment-provider-live-key", "File": "/src/app/settings.py", "StartLine": 3, "Secret": "REDACTED"}]))
    status, _, found = F.read_stage("secrets", tmp_path)
    assert found[0]["severity"] == "critical" and found[0]["id"] == "payment-provider-live-key"


def test_a_missing_or_empty_policy_fails_closed():
    assert decide("code", [f(severity="low")], {"block": {}, "report": {}})["verdict"] == "error"


def test_a_scope_result_with_findings_blocks_and_a_missing_one_is_an_error(tmp_path):
    assert F.read_stage("scope", tmp_path)[0] == "error"
    (tmp_path / "scope.json").write_text(json.dumps({"findings": [{"id": "protected-path", "severity": "critical", "package": "compose.yaml", "fix": False, "title": "t"}]}))
    status, _, found = F.read_stage("scope", tmp_path)
    assert status == "ok" and found[0]["package"] == "compose.yaml"


def test_a_run_that_leaves_a_defined_stage_out_is_partial_not_released(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"findings": []}))
    (tmp_path / "model_eval.raw").write_text(json.dumps({"runs": [True] * 20, "source": "x"}))
    (tmp_path / "model_eval.exit").write_text("0")
    policy = tmp_path / "p.yaml"
    policy.write_text(json.dumps(POLICY))
    assert gate.main(str(tmp_path), str(policy), ["model_eval"], gate.REQUIRED) == 3
    assert json.loads((tmp_path / "decision.json").read_text())["decision"] == "partial"
