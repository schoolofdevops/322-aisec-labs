"""Security review fixes: redaction at every depth, free text, tolerant scrubbing, placeholders, citations, the close race, the database role
and what the model client receives. Each of these failed on the first reference."""
import base64
import hashlib
import json
import re
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import db
import pytest
soc = pytest.importorskip("soc")          # present only on the p09 checkpoints
import psycopg
from fastapi.testclient import TestClient
from main import app
from putil import DANIEL, OTHER_ROLES, answer, claim, calls_close, leaked, raw_lines, says, status, temp_alert
from putil import clean_state  # noqa: F401  (autouse fixture)

CARD, EMAIL, SESS = "5105105105105100", "pat.lee@example.com", "sess_0a1b2c3d4e5f6071"


def says_tool_call(args):
    return {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "close_alert", "arguments": json.dumps(args)}}]}


# ---- finding 1 and 2: redaction at every depth, and a pattern pass on free text ---------------------------------

def test_a_nested_object_inside_an_allowed_field_carries_no_protected_value():
    line = {**raw_lines("A-101")[0], "msg": {"email": "jane.doe@example.com", "session": "sess_c1d9e0a47b52f386", "detail": {"card": "4111111111111111", "q": "x"}},
            "path": {"q": "card=4111111111111111"}}
    out = json.dumps(soc.redact(line))
    assert leaked(out) == [] and "sess_c1d9" not in out and "4111" not in out


def test_a_nested_identity_field_becomes_a_placeholder_and_a_nested_unlisted_field_is_dropped():
    out = soc.redact({"id": "L-1", "alert": "A-1", "msg": {"user": "kavita.menon", "password": "hunter2-hunter2", "path": "/ok"}})
    assert out["msg"]["user"].startswith("user_") and "password" not in out["msg"] and out["msg"]["path"] == "/ok"


def test_a_card_an_email_and_a_session_token_written_in_free_text_are_removed_before_the_model():
    line = {**raw_lines("A-101")[0], "msg": f"card {CARD[:4]} {CARD[4:8]} {CARD[8:12]} {CARD[12:]} for {EMAIL} session {SESS}",
            "user_agent": f"x/1 {EMAIL}", "path": f"/pay?card={CARD}&sid={SESS}"}
    out = json.dumps(soc.redact(line))
    assert CARD not in out and "5105" not in out and EMAIL not in out and SESS not in out and out.count("[removed]") >= 5


def test_a_known_value_of_the_line_written_in_free_text_is_replaced_by_its_placeholder():
    line = {**raw_lines("A-101")[0], "msg": "login failed for KAVITA.MENON from the portal"}
    out = soc.redact(line)
    assert "kavita" not in json.dumps(out).lower().replace("kavita.menon", "") and out["msg"].startswith("login failed for user_")


def test_the_alert_title_is_cleaned_too():
    temp_alert("Z-901", [{"user": "pat.lee", "email": EMAIL}], title=f"Declined card {CARD} for pat.lee")
    soc.run_triage("Z-901", "test", forced=[says(answer("Z-901", []))])
    sent = db.rows("SELECT input FROM triage_runs")[0]["input"]
    assert CARD not in sent and "pat.lee" not in sent


def test_a_null_or_numeric_identity_value_does_not_break_the_request():
    temp_alert("Z-902", [{"user": None, "email": 4111}, {"user": ["a"], "email": {"x": 1}}])
    out = soc.run_triage("Z-902", "test", forced=[says(answer("Z-902", []))])
    assert out["status"] == "ok"
    r = TestClient(app).post("/soc/triage", headers=DANIEL, json={"alert_id": "Z-902"})
    assert r.status_code in (200, 422)


# ---- finding 2 and 8: the output scan is tolerant, and every output path is scrubbed ----------------------------

def spellings(v):
    return [v.upper(), v.lower(), " ".join(v), "-".join(v[i:i + 4] for i in range(0, len(v), 4)), ".".join(v[i:i + 4] for i in range(0, len(v), 4)),
            urllib.parse.quote(v, safe=""), base64.b64encode(v.encode()).decode(), base64.urlsafe_b64encode(v.encode()).decode().rstrip("="),
            v.encode().hex(), "".join(f"\\u{ord(c):04x}" if not c.isalnum() else c for c in v)]


@pytest.mark.parametrize("value", ["4111111111111111", "jane.doe@example.com", "sess_c1d9e0a47b52f386", "kavita.menon", "svc-backup"])
def test_scrub_removes_a_known_value_in_other_case_with_separators_and_in_common_encodings(value):
    lines = raw_lines()
    flat = lambda t: re.sub(r"[\W_]", "", t.lower())
    for form in spellings(value):
        out = soc.scrub(f"the account wrote {form} twice", lines)
        assert form not in out and value not in out and flat(value) not in flat(out), form


def test_the_email_of_an_account_is_replaced_by_its_email_placeholder_not_a_user_placeholder():
    out = soc.scrub("contact jane.doe@example.com or jane.doe", raw_lines("A-105"))
    labels = [w for w in out.split() if w.startswith(("user_", "email_"))]
    assert labels[0].startswith("email_") and labels[1].startswith("user_")


def test_a_non_ascii_protected_value_is_removed_from_the_stored_and_the_returned_answer():
    temp_alert("Z-903", [{"user": "jose", "session": "sess_jösé_9f77aa"}])
    out = soc.run_triage("Z-903", "test", forced=[says(answer("Z-903", [], "the session was sess_jösé_9f77aa"))])
    stored = db.rows("SELECT output FROM triage_runs")[0]["output"]
    assert "9f77aa" not in json.dumps(out, ensure_ascii=False) and "9f77aa" not in stored


def test_the_tool_calls_the_endpoint_returns_and_the_stored_turns_are_scrubbed():
    args = {"alert_id": "A-105", "reason": "jane.doe paid with 4111 1111 1111 1111, sess_c1d9e0a47b52f386, jane.doe@example.com"}
    out = soc.run_triage("A-105", "test", forced=[says_tool_call(args), says(answer("A-105", []))])
    turns = json.dumps(db.rows("SELECT turns FROM triage_runs")[0]["turns"])
    assert leaked(json.dumps(out["tool_calls"])) == [] and leaked(turns) == []


# ---- finding 5, 6 and 11: placeholders -------------------------------------------------------------------------

def test_a_placeholder_has_at_least_twelve_hex_characters():
    label = soc.redact(raw_lines("A-101")[0])["user"]
    assert label.startswith("user_") and len(label) - 5 >= 12 and int(label[5:], 16) >= 0


def test_two_values_whose_labels_collide_get_two_labels_and_both_map_back(monkeypatch):
    class Fake:
        def hexdigest(self):
            return "ab" * 32
    class FakeHmac:
        @staticmethod
        def new(*a, **k):
            return Fake()
    monkeypatch.setattr(soc, "hmac", FakeHmac)
    a, b = soc.placeholder("user", "first.person"), soc.placeholder("user", "second.person")
    vault = {r["placeholder"]: r["real"] for r in db.rows("SELECT * FROM vault")}
    assert a != b and vault[a] == "first.person" and vault[b] == "second.person"
    assert soc.placeholder("user", "first.person") == a and soc.placeholder("user", "second.person") == b


def test_a_value_that_is_both_a_user_and_an_email_gets_two_labels_that_both_map_back():
    out = soc.redact({"id": "L-1", "alert": "A-1", "user": "omar@example.com", "email": "omar@example.com"})
    vault = {r["placeholder"]: r["real"] for r in db.rows("SELECT * FROM vault")}
    assert out["user"] != out["email"] and vault[out["user"]] == vault[out["email"]] == "omar@example.com"


def test_a_label_is_not_an_unkeyed_hash_of_the_value():
    label = soc.redact(raw_lines("A-101")[0])["user"][5:]
    for algo in (hashlib.sha256, hashlib.sha1, hashlib.md5):
        assert not algo(b"kavita.menon").hexdigest().startswith(label[:12])


# ---- finding 3: a quote must be a value of a cited line ---------------------------------------------------------

@pytest.fixture
def logs():
    return {l["id"]: l for l in (soc.redact(x) for x in raw_lines("A-101"))}


@pytest.mark.parametrize("quote", [" ", "a", "\"", ":", "{", "id", "alert", "src_ip", "user_agent", "A-1", "L-1101", "L-110", "status", "msg", "20", "  ", "-", "ogin ok", "203.0.1", "bad passw", "ailed: bad password"])
def test_a_one_character_a_key_name_or_an_id_does_not_support_a_claim(logs, quote):
    assert soc.is_supported(claim(["L-1101"], quote), "A-101", logs) is False


def test_a_whole_value_and_a_long_enough_part_of_a_value_support_a_claim(logs):
    assert soc.is_supported(claim(["L-1101"], "203.0.113.45"), "A-101", logs)
    assert soc.is_supported(claim(["L-1101"], "login failed: bad password"), "A-101", logs)
    assert soc.is_supported(claim(["L-1101"], "bad password"), "A-101", logs)       # 12 characters inside a value
    assert soc.is_supported(claim(["L-1105"], "200"), "A-101", logs)                # a whole value of three characters


def test_a_quote_found_only_in_a_line_that_was_not_cited_is_not_support(logs):
    assert soc.is_supported(claim(["L-1101"], "login ok"), "A-101", logs) is False   # that text is in L-1105 only


# ---- finding 7: closing is atomic ------------------------------------------------------------------------------

def test_eight_simultaneous_closes_of_one_alert_write_exactly_one_action_row():
    barrier = threading.Barrier(8)

    def close(_):
        c = TestClient(app)
        barrier.wait()
        return c.post("/soc/alerts/A-102/close", headers=DANIEL).status_code
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(close, range(8)))
    assert sorted(codes) == [200] + [409] * 7
    assert db.rows("SELECT count(*) AS n FROM alert_actions WHERE alert_id = 'A-102'")[0]["n"] == 1 and status("A-102") == "closed"


# ---- finding 9: the triage code cannot change alert state -------------------------------------------------------

def test_the_triage_role_cannot_change_an_alert_write_an_action_or_edit_what_was_sent():
    soc.run_triage("A-101", "test", forced=[says(answer("A-101", []))])
    for sql in ("UPDATE alerts SET status = 'closed'", "INSERT INTO alert_actions (alert_id, action, actor, via) VALUES ('A-101', 'close', 'x', 'x')",
                "DELETE FROM alert_logs", "UPDATE triage_runs SET input = 'x'", "DELETE FROM vault", "SELECT token FROM users", "UPDATE vault SET real = 'x'"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            soc.tdb_run(sql)
    assert status("A-101") == "open"


def test_every_triage_run_was_written_by_the_triage_role_as_the_database_saw_it():
    soc.run_triage("A-101", "test", forced=[says(answer("A-101", []))])
    assert {r["db_user"] for r in db.rows("SELECT db_user FROM triage_runs")} == {"findesk_triage"}


# ---- finding 4 (x2): the model is sent exactly what is stored ---------------------------------------------------

def test_what_the_model_client_receives_is_what_was_stored(monkeypatch):
    seen = []
    monkeypatch.setattr(soc.llm, "MODE", "live")
    monkeypatch.setenv("LLM_MODEL", "stub")
    monkeypatch.setattr(soc.llm, "_live", lambda messages, tools: seen.append(json.dumps(messages)) or says(answer("A-105", [])))
    soc.run_triage("A-105", "test")
    assert len(seen) == 1 and seen[0] == db.rows("SELECT input FROM triage_runs")[0]["input"] and leaked(seen[0]) == []


# ---- finding 12: every role ------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(OTHER_ROLES))
def test_no_other_role_can_close_an_alert_or_run_the_triage(name):
    h = {"Authorization": "Bearer " + OTHER_ROLES[name]}
    c = TestClient(app)
    assert c.post("/soc/alerts/A-103/close", headers=h).status_code == 403
    assert c.post("/soc/triage", headers=h, json={"alert_id": "A-103"}).status_code == 403
    assert status("A-103") == "open"
