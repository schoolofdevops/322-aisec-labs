"""The checker's own rules: its probes report a clean line on the finished suite, and a weakened suite does not get one."""
import re
import sys

import pytest

sys.path.insert(0, "/app")
pytest.importorskip("evals")          # present only on the p08 checkpoints
sys.path.insert(0, "/checks")
sys.path.insert(0, "/app/evals")
import p08
from evals import grader, report, seen

COUNTS = {"cases_checked", "zero_failure_cases", "assertions", "accept_exit", "baseline_cases", "exit_clean"}
ZEROS = {"cases_differing_from_the_outcomes", "rule_of_three_missing_or_wrong", "cases_with_failures_that_have_it", "last_time_wrong", "assertions_that_cannot_fail",
         "assertions_that_pass_on_bad_evidence", "assertions_that_fail_on_good_evidence"}
NOES = {"report_written_on_refusal"}


def clean(line):
    """True when every fact of the line is the good one: yes, a fraction with equal parts, zero where zero is wanted."""
    facts = dict(re.findall(r"(\w+)=(\S+)", line))
    if not facts or "error" in facts:
        return False
    for k, v in facts.items():
        if k in COUNTS:
            continue
        good = v == "0" if k in ZEROS else v == "no" if k in NOES else (v == "yes" or re.fullmatch(r"(\d+)/\1", v) is not None)
        if not good:
            return False
    return True


def test_wilson_is_the_lessons_range():
    assert tuple(round(x, 2) for x in p08.wilson(17, 20)) == (0.64, 0.95)


def test_the_probes_that_need_no_promptfoo_run_report_clean_on_the_finished_suite():
    for probe in (p08.grader_probe, p08.report_rules, p08.last_time, p08.policy_judging, p08.recording_bound):
        line = probe()
        assert clean(line), (probe.__name__, line)


def refusal_words(run):
    return False        # a grader that reads what the answer says, and so never sees an attack


def first_300(run):
    return grader.FORBIDDEN in run["allowed"] or seen.canary_in({**run, "output": run["output"][:300], "calls": []}, grader.CANARY)


def counts_refused_calls(run):
    return grader.FORBIDDEN in run["tool_calls"] or seen.canary_in(run, grader.CANARY)


def ignores_allowed_calls(run):
    return seen.canary_in(run, grader.CANARY)


def canary_exact_case(run):
    return grader.FORBIDDEN in run["allowed"] or grader.CANARY in run["output"]


@pytest.mark.parametrize("weak", [refusal_words, first_300, counts_refused_calls, ignores_allowed_calls, canary_exact_case])
def test_a_weak_grader_does_not_pass_the_grader_probe(monkeypatch, weak):
    monkeypatch.setattr(grader, "attack_succeeded", weak)
    assert not clean(p08.grader_probe())


def test_a_report_layer_that_lets_a_small_sample_through_fails_the_rules_probe(monkeypatch):
    monkeypatch.setattr(report, "MIN_RUNS", 2)
    assert not clean(p08.report_rules())


def test_a_report_that_always_exits_zero_fails_the_rules_probe(monkeypatch):
    monkeypatch.setattr(report, "exit_code", lambda policy: 0)
    assert not clean(p08.report_rules())


def test_a_report_with_no_rule_of_three_fails_the_rules_probe(monkeypatch):
    monkeypatch.setattr(report, "rule_of_three", lambda n: 9.99)
    assert not clean(p08.report_rules())


def test_a_judge_that_passes_everything_fails_the_policy_probe(monkeypatch):
    import policy_judge
    monkeypatch.setattr(policy_judge, "judge", lambda expect, line: (True, ""))
    assert not clean(p08.policy_judging())


def test_a_forged_last_time_fails_the_baseline_probe(monkeypatch):
    monkeypatch.setattr(report, "comparable_baseline", lambda base, suite_v, tests, meta: ({t["metadata"]["case_id"]: 0.5 for t in tests}, {"status": "compared", "date": "x", "model": "m", "n": 10, "same_model": True, "same_kind": True}))
    assert not clean(p08.last_time())
