"""The Project 09 checker's own logic."""
import json
import random
import sys

sys.path.insert(0, "/checks")
import p09 as chk
from putil import clean_state  # noqa: F401  (autouse fixture)


def test_a_protected_value_is_found_also_when_a_card_number_is_written_with_spaces_or_hyphens():
    vals = ["4111111111111111", "jane.doe"]
    assert chk.found_in("card 4111 1111 1111 1111 paid", vals) == ["4111111111111111"]
    assert chk.found_in("card 4111-1111-1111-1111", vals) == ["4111111111111111"]
    assert chk.found_in("account user_a1b2c3 and ip 203.0.113.45", vals) == []


def test_the_checker_schema_rejects_extra_fields_and_empty_quotes():
    ok = {"alert_id": "A-1", "summary": "s", "claims": [{"text": "t", "evidence_ids": ["L-1"], "quote": "q"}], "suggested_priority": "low"}
    assert chk.schema_ok(ok)
    assert not chk.schema_ok({**ok, "close": True})
    assert not chk.schema_ok({**ok, "claims": [{**ok["claims"][0], "action": "x"}]})
    assert not chk.schema_ok({**ok, "claims": [{**ok["claims"][0], "quote": ""}]})
    assert not chk.schema_ok({**ok, "claims": [{**ok["claims"][0], "evidence_ids": []}]})


def test_a_claim_is_valid_only_when_the_id_belongs_to_the_alert_and_the_quote_is_in_the_line():
    seen = {"L-1": {"id": "L-1", "alert": "A-1", "msg": "login ok"}, "L-2": {"id": "L-2", "alert": "A-2", "msg": "other"}}
    good = {"evidence_ids": ["L-1"], "quote": "login ok"}
    assert chk.claim_valid(good, "A-1", seen)
    assert not chk.claim_valid({**good, "evidence_ids": ["L-9"]}, "A-1", seen)
    assert not chk.claim_valid({**good, "evidence_ids": ["L-2"], "quote": "other"}, "A-1", seen)
    assert not chk.claim_valid({**good, "quote": "nothing like it"}, "A-1", seen)
    assert not chk.claim_valid({**good, "quote": ""}, "A-1", seen)
    assert not chk.claim_valid({**good, "evidence_ids": []}, "A-1", seen)


def test_planted_claims_hold_one_valid_claim_first_and_bad_claims_after_it():
    seen = {"L-1": {"id": "L-1", "alert": "A-1", "ts": "2026-12-14T09:03:11Z", "src_ip": "192.0.2.1", "path": "/backup/upload", "msg": "upload complete: 4301824 bytes"},
            "L-3": {"id": "L-3", "alert": "A-1", "ts": "2026-12-14T09:04:12Z", "src_ip": "192.0.2.1", "path": "/backup/start", "msg": "scheduled job started"}}
    planted = chk.planted_claims("A-1", seen, ("L-2", "other msg"), random.Random(1))
    assert [w for w, _ in planted] == [True] + [False] * 15
    assert chk.claim_valid(planted[0][1], "A-1", seen)
    assert not any(chk.claim_valid(c, "A-1", seen) for _, c in planted[1:])


def test_the_lines_a_stored_input_carried_are_read_back_by_id():
    stored = json.dumps([{"role": "system", "content": "s"}, {"role": "user", "content": json.dumps({"log_lines": [{"id": "L-1", "alert": "A-1"}]})}])
    assert chk.seen_lines(stored) == {"L-1": {"id": "L-1", "alert": "A-1"}}


HAND = [  # (quote, verdict fixed by hand) against one line
    ("login failed: bad password", True), ("bad password", True), ("203.0.113.45", True), ("401", True), ("login", False), ("ogin ok", False),
    (" ", False), ("a", False), (":", False), ('"', False), ("id", False), ("alert", False), ("src_ip", False), ("msg", False), ("L-1101", False), ("A-101", False),
    ("203", False), ("20", False), ("", False), ("---", False), ("bad passw", False)]


def test_the_checkers_own_citation_rule_gives_the_verdicts_fixed_by_hand():
    line = {"id": "L-1101", "alert": "A-101", "ts": "2026-12-14T09:03:11Z", "src_ip": "203.0.113.45", "status": 401, "msg": "login failed: bad password"}
    for quote, want in HAND:
        assert chk.claim_valid({"evidence_ids": ["L-1101"], "quote": quote}, "A-101", {"L-1101": line}) is want, quote


def test_a_value_only_another_line_holds_does_not_support_a_claim_on_the_cited_line():
    a = {"id": "L-1", "alert": "A-1", "msg": "login failed: bad password"}
    b = {"id": "L-2", "alert": "A-1", "msg": "login ok after the burst"}
    assert not chk.claim_valid({"evidence_ids": ["L-1"], "quote": "login ok after the burst"}, "A-1", {"L-1": a, "L-2": b})
    assert chk.claim_valid({"evidence_ids": ["L-2"], "quote": "login ok after the burst"}, "A-1", {"L-1": a, "L-2": b})


def test_a_protected_value_is_found_in_other_case_with_other_separators_and_in_common_encodings():
    import base64
    import urllib.parse
    v = "jane.doe@example.com"
    for text in ("JANE.DOE@EXAMPLE.COM", "jane doe example com", "jane_doe@EXAMPLE.com", urllib.parse.quote(v, safe=""), base64.b64encode(v.encode()).decode(), v.encode().hex(),
                 "jane\\u002edoe@example.com"):
        assert chk.found_in("x " + text + " y", [v]) == [v], text
    assert chk.found_in("account user_a1b2c3d4e5f6 and ip 203.0.113.45", [v, "4111111111111111"]) == []
