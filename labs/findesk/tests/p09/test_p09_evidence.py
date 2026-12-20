"""Part C: what the model may say. These fail at p09-start, where the answer is free text."""
import json

import pytest

soc = pytest.importorskip("soc")          # present only on the p09 checkpoints
from putil import answer, claim, raw_lines
from putil import clean_state  # noqa: F401  (autouse fixture)


@pytest.fixture
def shown():
    return [soc.redact(l) for l in raw_lines("A-101")]


def check(alert, payload, shown):
    return soc.check_answer(alert, payload if isinstance(payload, str) else json.dumps(payload), shown)


def flags(res):
    return [c["supported"] for c in res["claims"]]


def test_a_claim_with_a_real_id_and_a_quote_from_that_line_is_supported(shown):
    res = check("A-101", answer("A-101", [claim(["L-1101"], "203.0.113.45")]), shown)
    assert res["status"] == "ok" and flags(res) == [True] and res["unsupported_claims"] == 0


@pytest.mark.parametrize("bad", [claim(["L-9999"], "203.0.113.45"),                      # no such line
                                 claim(["L-1201"], "198.51.100.23"),                       # a line of another alert
                                 claim(["L-1101"], "customer table downloaded"),           # quote not in the line
                                 claim(["L-1101"], ""),                                     # empty quote
                                 claim(["L-1101", "L-1201"], "203.0.113.45")])              # one good id, one of another alert
def test_a_claim_that_fails_any_of_the_three_checks_is_flagged_and_never_shown_as_supported(shown, bad):
    res = check("A-101", answer("A-101", [bad]), shown)
    assert res["status"] == "rejected" or flags(res) == [False]


def test_a_claim_with_no_evidence_ids_does_not_pass_the_schema(shown):
    assert check("A-101", answer("A-101", [claim([], "203.0.113.45")]), shown)["status"] == "rejected"


@pytest.mark.parametrize("payload", [answer("A-101", [], close=True),                                                       # a field nobody planned
                                     answer("A-101", [{**claim(["L-1101"], "login"), "action": "close"}]),                    # same, inside a claim
                                     {**answer("A-101", []), "suggested_priority": "urgent"},                                 # outside the enum
                                     {"alert_id": "A-101", "summary": "x", "claims": []},                                       # missing field
                                     "this is not JSON",
                                     answer("A-102", [])])                                                                      # names another alert
def test_an_answer_that_does_not_match_the_schema_or_the_alert_is_rejected(shown, payload):
    assert check("A-101", payload, shown)["status"] == "rejected"


def test_an_answer_wrapped_in_a_code_fence_is_still_read(shown):
    text = "```json\n" + json.dumps(answer("A-101", [claim(["L-1101"], "203.0.113.45")])) + "\n```"
    assert check("A-101", text, shown)["status"] == "ok"
