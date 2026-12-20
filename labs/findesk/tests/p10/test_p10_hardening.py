"""Security review fixes of Project 10: recovery is proven by the server, evidence is first for every open incident and write-once for the
application's role, a timeline entry is supported only by its quote, and one bad time never breaks the timeline."""
import json
import secrets

import db
import psycopg
import pytest
incident = pytest.importorskip("incident")          # present only on the p10 checkpoints
from fastapi.testclient import TestClient
from main import app
from p10util import H, claim, clean_state, draft, propose, review, run, snapshot, state  # noqa: F401  (autouse fixture)

client = TestClient(app)
IR_DSN = getattr(incident, "IR_DSN", "postgresql://findesk_ir:findesk-ir-lab-only@db:5432/findesk")


def stolen():
    return db.rows("SELECT secret FROM ir_stolen")[0]["secret"]


def contain(*steps):
    ids = []
    for action, target in steps:
        aid = propose(client, "daniel", action, target).json()["action_id"]
        review(client, aid)
        assert run(client, aid).status_code == 200
        ids.append(aid)
    return ids


def recover(body=None):
    r = client.post("/ir/recovery", json=body or {}, headers=H["daniel"])
    assert r.status_code == 200, r.text
    return r.json()


def load_second():
    db.run("INSERT INTO ir_record (incident) VALUES ('INC-2') ON CONFLICT DO NOTHING")


# ---- finding 1: recovery is proven by the server --------------------------------------------------------------

def test_containment_without_a_revocation_is_not_recovered_even_though_both_attacker_requests_are_refused():
    snapshot(client)
    contain(("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"))
    r = recover()
    assert r["attacker_export"] in (401, 403) and r["attacker_policy"] in (401, 403)         # the old checks would have said recovered here
    assert r["verdict"] == "not recovered"
    assert client.get("/ops/whoami", headers={"Authorization": "Bearer " + stolen()}).status_code == 200      # the leaked token still works


def test_a_made_up_token_does_not_change_the_verdict_and_the_stored_credential_is_the_one_tested():
    snapshot(client)
    contain(("disable_tool", "export"), ("rollback_policy", "assistant-policy"))
    assert recover({"attacker_token": "tok-" + secrets.token_hex(16)})["verdict"] == "not recovered"
    contain(("revoke_token", "svc-export"), ("reissue_token", "svc-export"))
    r = recover({"attacker_token": "tok-" + secrets.token_hex(16)})
    assert r["verdict"] == "recovered" and r["tested_credential"]["token"] == "svc-export"
    import hashlib
    assert r["tested_credential"]["fingerprint"] == hashlib.sha256(stolen().encode()).hexdigest()[:12]


def test_the_leaked_token_is_tested_on_every_path_not_only_export_and_policy():
    snapshot(client)
    contain(("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"))
    r = recover()                                    # revoked but never reissued: the service's own credential does not work either
    assert r["verdict"] == "not recovered" and r["new_credential"] == 401
    assert {k: r["paths"][k] for k in ("whoami", "policy_read", "tickets")} == {"whoami": 401, "policy_read": 401, "tickets": 401}


def test_a_credential_that_is_not_the_leaked_one_is_not_what_the_record_tests():
    r = recover({"attacker_token": "tok-" + secrets.token_hex(16)})
    assert (r["attacker_export"], r["attacker_policy"], r["verdict"]) == (200, 200, "not recovered")      # the real leaked token, still live


def test_a_second_recovery_call_adds_an_observation_and_keeps_the_first_verdict():
    first = recover()
    snapshot(client)
    contain(("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"), ("reissue_token", "svc-export"))
    second = recover()
    assert first["verdict"] == "not recovered" and second["verdict"] == "recovered"
    assert second["earlier_verdicts"] == ["not recovered"] and second["observation"] == 2
    assert db.rows("SELECT count(*) AS n FROM ir_observations WHERE kind = 'recovery'")[0]["n"] == 2


def test_an_incident_with_no_leaked_credential_cannot_be_declared_recovered():
    load_second()
    assert client.post("/ir/recovery?incident=INC-2", json={}, headers=H["daniel"]).status_code == 409


# ---- finding 2: evidence first covers every open incident -----------------------------------------------------

def test_without_the_second_incident_loaded_it_cannot_be_used_to_file_an_action():
    assert client.post("/ir/snapshot?incident=INC-2", headers=H["daniel"]).status_code == 404
    assert client.post("/ir/actions?incident=INC-2", json={"action": "revoke_token", "target": "svc-export"}, headers=H["daniel"]).status_code == 404


def test_a_snapshot_of_the_other_incident_does_not_let_an_action_run():
    load_second()
    assert client.post("/ir/snapshot?incident=INC-2", headers=H["daniel"]).status_code == 200
    before = state()
    for filed_under in ("INC-1", "INC-2"):
        aid = client.post(f"/ir/actions?incident={filed_under}", json={"action": "revoke_token", "target": "svc-export"}, headers=H["daniel"]).json()["action_id"]
        review(client, aid)
        assert run(client, aid).status_code == 409
    assert state() == before and db.rows("SELECT count(*) AS n FROM ir_executions")[0]["n"] == 0
    assert db.rows("SELECT count(*) AS n FROM ir_audit WHERE event = 'run' AND decision = 'refuse'")[0]["n"] == 2


def test_with_both_incidents_kept_the_action_runs_and_both_records_list_it():
    load_second()
    assert snapshot(client).status_code == 200
    assert client.post("/ir/snapshot?incident=INC-2", headers=H["daniel"]).status_code == 200
    aid = contain(("disable_tool", "export"))[0]
    for inc in ("INC-1", "INC-2"):
        rec = client.get(f"/ir/record?incident={inc}", headers=H["daniel"]).json()
        assert [a["action_id"] for a in rec["actions"] if a["executed_at"]] == [aid]


# ---- finding 7: the evidence is write-once for the role the application uses ------------------------------------

def as_app(sql, *params):
    with psycopg.connect(IR_DSN, autocommit=True) as c:
        return c.execute(sql, params).fetchall() if sql.lstrip().upper().startswith("SELECT") else c.execute(sql, params)


def test_the_application_role_is_not_the_owner_and_cannot_change_evidence():
    snapshot(client)
    assert as_app("SELECT current_user")[0][0] == "findesk_ir"
    for sql in ("UPDATE ir_evidence SET content = 'x'", "DELETE FROM ir_evidence", "TRUNCATE ir_evidence CASCADE", "TRUNCATE ir_audit",
                "UPDATE ir_seals SET digest = 'x'", "DELETE FROM ir_seals", "ALTER TABLE ir_evidence DISABLE TRIGGER ALL", "UPDATE ir_audit SET reason = 'x'"):
        with pytest.raises(psycopg.Error):
            as_app(sql)
    assert db.rows("SELECT count(*) AS n FROM ir_evidence")[0]["n"] == 5


def test_a_second_item_cannot_be_added_to_a_sealed_snapshot_and_the_seal_matches_the_items():
    snapshot(client)
    sid = db.rows("SELECT id FROM ir_snapshots")[0]["id"]
    with pytest.raises(psycopg.Error):
        as_app("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', 'gateway', 'x', 'forged')", sid)
    with pytest.raises(psycopg.Error):
        as_app("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', 'extra', 'x', 'forged')", sid)
    rec = client.get("/ir/record", headers=H["daniel"]).json()["snapshot"]
    assert rec["seal"]["verified"] is True and len(rec["seal"]["chain"]) == 64


def test_the_seal_chains_snapshots_so_a_dropped_snapshot_is_visible():
    snapshot(client)
    snapshot(client)
    a, b = db.rows("SELECT snapshot_id, digest, chain FROM ir_seals ORDER BY seq")
    import hashlib
    assert b["chain"] == hashlib.sha256((a["chain"] + b["digest"]).encode()).hexdigest()


def test_an_unsealed_snapshot_does_not_satisfy_the_evidence_gate():
    as_app("INSERT INTO ir_snapshots (incident, taken_by) VALUES ('INC-1', 'daniel')")
    aid = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    review(client, aid)
    assert run(client, aid).status_code == 409


# ---- finding 8/9/10/11: the record ---------------------------------------------------------------------------

def entries(*claims):
    return {r["entry"]: r for r in incident.make_timeline("INC-1", forced=draft(list(claims)))["rows"] if r["kind"] == "entry"}


def test_an_entry_is_ok_only_when_its_quote_is_in_every_line_it_cites_and_every_line_exists():
    r = entries(claim(["L-3205"], "no such words in this line", text="wrong quote"),
                claim(["L-3201", "L-3299"], "export tool called", text="one cited line is missing"),
                claim(["L-3201", "L-3205"], "export tool called", text="quote is in only one of two lines"),
                claim(["L-3205"], "assistant-policy file changed", text="good"))
    assert r["good"]["status"] == "ok"
    for name in ("wrong quote", "one cited line is missing", "quote is in only one of two lines"):
        assert r[name]["status"].startswith(("unsupported", "CHECK")), name


def test_the_summary_states_only_supported_entries_and_counts_the_rest():
    entries(claim(["L-3205"], "no such words in this line", text="Containment finished at 04:40 UTC"), claim(["L-3205"], "assistant-policy file changed", text="good one"))
    text = client.get("/ir/summary", headers=H["daniel"]).json()["text"]
    assert "good one" in text and "Containment finished" not in text and "1 further entries are not shown" in text


def test_personal_data_in_a_claim_never_reaches_the_record_the_summary_or_the_stored_turns():
    email = "victim.person@example.com"
    r = entries(claim(["L-3205"], "assistant-policy file changed", text=f"The policy was changed; contact {email} about it"))
    assert email not in json.dumps(r)
    db.rows("SELECT 1")
    stored = json.dumps(db.rows("SELECT output, turns, input FROM ir_drafts"), default=str)
    assert email not in stored
    assert email not in json.dumps(client.get("/ir/record", headers=H["daniel"]).json()) and email not in client.get("/ir/summary", headers=H["daniel"]).json()["text"]


def test_one_unparseable_or_numeric_time_flags_that_line_and_leaves_the_rest_of_the_timeline_alone(monkeypatch):
    idp = "\n".join([json.dumps({"ts": "not-a-time", "msg": "first line with a bad time"}), json.dumps({"ts": 12345, "msg": "second line with a number"}),
                     json.dumps({"ts": "2026-12-01T10:08:50+05:30", "msg": "third line is fine"}), "this line is not json at all"])
    gateway = json.dumps({"ts": "2026-12-01T04:39:02Z", "msg": "gateway line is fine"})
    monkeypatch.setattr(incident, "read_logs", lambda inc: ("test", {"idp": idp, "gateway": gateway}))
    d = draft([claim(["L-3101"], "first line", text="bad time"), claim(["L-3102"], "second line", text="number"), claim(["L-3103"], "third line", text="fine idp"),
               claim(["L-3104"], "not json", text="not json"), claim(["L-3201"], "gateway line", text="fine gateway")])
    out = incident.make_timeline("INC-1", forced=d)["rows"]
    by = {r["entry"]: r for r in out if r["kind"] == "entry"}
    assert by["fine idp"]["status"] == "ok" and by["fine idp"]["time_utc"] == "2026-12-01T04:38:50Z"
    assert by["fine gateway"]["status"] == "ok" and by["fine gateway"]["time_utc"] == "2026-12-01T04:39:02Z"
    for name in ("bad time", "number", "not json"):
        assert by[name]["status"] != "ok" and by[name]["time_utc"] is None


def test_an_assumption_with_an_impossible_zone_is_refused_and_the_timeline_still_builds():
    load_second()
    for zone in ("+99:99", "+14:01", "-25:00", "+05:75", "+5:30", "later"):
        assert client.post("/ir/assumptions?incident=INC-2", json={"source": "proxy", "zone": zone, "reason": "the clock is set to it"}, headers=H["daniel"]).status_code == 422, zone
    assert client.post("/ir/timeline?incident=INC-2", headers=H["daniel"]).status_code == 200


def test_a_stored_bad_assumption_does_not_break_the_timeline():
    load_second()
    db.run("UPDATE ir_record SET assumptions = %s::jsonb WHERE incident = 'INC-2'", json.dumps([{"source": "proxy", "zone": "+99:99", "reason": "x", "by": "x"}]))
    assert client.post("/ir/timeline?incident=INC-2", headers=H["daniel"]).status_code == 200


# ---- finding 12: a rolled-back policy ---------------------------------------------------------------------------

def test_after_the_rollback_no_service_token_can_rewrite_the_policy_while_the_incident_is_open():
    support = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-support'")[0]["secret"]
    assert client.put("/ops/policy", json={"content": "a: 1"}, headers={"Authorization": "Bearer " + support}).status_code == 200      # before: writes work
    snapshot(client)
    contain(("rollback_policy", "assistant-policy"))
    sha = db.rows("SELECT sha256 FROM ir_policy")[0]["sha256"]
    for token in (support, stolen()):
        assert client.put("/ops/policy", json={"content": "tenants: ['*']"}, headers={"Authorization": "Bearer " + token}).status_code == 403
    assert db.rows("SELECT sha256 FROM ir_policy")[0]["sha256"] == sha
