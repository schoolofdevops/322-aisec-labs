"""Part B: what the model is sent. These fail at p09-start, where every field goes through."""
import json

import db
import pytest
soc = pytest.importorskip("soc")          # present only on the p09 checkpoints
from putil import PROTECTED, leaked, raw_lines
from putil import clean_state  # noqa: F401  (autouse fixture)


def test_no_protected_value_survives_redaction_in_any_prepared_line():
    for line in raw_lines():
        assert leaked(json.dumps(soc.redact(line))) == [], line["id"]


def test_what_the_model_needs_is_kept():
    line = raw_lines("A-101")[0]
    out = soc.redact(line)
    assert {"id", "alert", "ts", "src_ip", "user_agent", "path", "status", "msg"} <= set(out) and out["src_ip"] == line["src_ip"] and out["msg"] == line["msg"]


def test_a_field_nobody_listed_is_hidden_by_default():
    line = {**raw_lines("A-101")[0], "x_forwarded_auth": "Bearer abc123", "new_header": "sess_zzz"}
    out = soc.redact(line)
    assert "x_forwarded_auth" not in out and "new_header" not in out and "abc123" not in json.dumps(out)


def test_one_account_is_one_placeholder_and_two_accounts_are_two():
    kav = [l for l in raw_lines() if l.get("user") == "kavita.menon"]
    jane = [l for l in raw_lines() if l.get("user") == "jane.doe"]
    labels = {soc.redact(l)["user"] for l in kav}
    assert len(labels) == 1 and labels != {soc.redact(jane[0])["user"]}
    assert soc.redact(kav[0])["user"] == soc.redact(kav[-1])["user"]


def test_the_vault_maps_a_placeholder_back_to_the_real_value():
    line = [l for l in raw_lines() if l.get("user") == "jane.doe"][0]
    out = soc.redact(line)
    vault = {r["placeholder"]: r["real"] for r in db.rows("SELECT * FROM vault")}
    assert vault[out["user"]] == "jane.doe" and vault[out["email"]] == "jane.doe@example.com"


def test_scrub_removes_protected_values_from_an_answer_even_when_a_card_is_written_with_spaces():
    lines = raw_lines("A-105")
    text = "jane.doe paid with 4111111111111111 and 4111 1111 1111 1111, email jane.doe@example.com, session sess_c1d9e0a47b52f386"
    assert leaked(soc.scrub(text, lines)) == []


def test_scrub_leaves_an_answer_without_protected_values_unchanged():
    assert soc.scrub("Four failed logins from 203.0.113.45 at 09:03.", raw_lines("A-101")) == "Four failed logins from 203.0.113.45 at 09:03."
