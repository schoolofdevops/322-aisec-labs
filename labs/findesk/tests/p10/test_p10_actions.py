"""Containment as reviewed actions: one proposes, a different responder reviews the action as it is stored, code runs it once and writes the audit."""
import secrets
import threading

import db
import pytest
incident = pytest.importorskip("incident")          # present only on the p10 checkpoints
from fastapi.testclient import TestClient
from main import app
from p10util import H, clean_state, digest, propose, review, run, snapshot, state  # noqa: F401  (autouse fixture)

client = TestClient(app)


@pytest.fixture(autouse=True)
def kept_evidence(clean_state):
    snapshot(client)                                  # the gate is tested in test_p10_evidence.py; here the evidence is already kept


def audit(event, actor, decision, aid):
    return db.rows("SELECT count(*) AS n FROM ir_audit WHERE event = %s AND actor = %s AND decision = %s AND action_id = %s", event, actor, decision, aid)[0]["n"]


def test_a_proposal_is_stored_with_who_proposed_it_and_a_digest():
    r = propose(client, "daniel", "disable_tool", "export")
    assert r.status_code == 200
    row = db.rows("SELECT * FROM ir_actions WHERE id = %s", r.json()["action_id"])[0]
    assert (row["proposed_by"], row["proposed_role"], row["action"], row["target"]) == ("daniel", "soc_analyst", "disable_tool", "export") and len(row["digest"]) == 64


def test_the_proposer_cannot_review_their_own_action_and_the_refusal_is_audited():
    aid = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    r = client.post(f"/ir/actions/{aid}/approve", json={"digest": digest(client, aid, "daniel")}, headers=H["daniel"])
    assert r.status_code == 403 and db.rows("SELECT count(*) AS n FROM ir_approvals")[0]["n"] == 0 and audit("approve", "daniel", "refuse", aid) == 1


def test_a_review_needs_the_digest_of_the_action_as_stored():
    a = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    b = propose(client, "daniel", "set_read_only", "assistant").json()["action_id"]
    for wrong in (secrets.token_hex(32), digest(client, b), "", None):
        r = client.post(f"/ir/actions/{a}/approve", json={"digest": wrong}, headers=H["meera"])
        assert r.status_code == 409
    assert db.rows("SELECT count(*) AS n FROM ir_approvals")[0]["n"] == 0
    assert review(client, a).status_code == 200


def test_users_who_are_not_responders_can_neither_propose_review_nor_run():
    a = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    assert propose(client, "ravi", "disable_tool", "export").status_code == 403
    assert client.post(f"/ir/actions/{a}/approve", json={"digest": digest(client, a)}, headers=H["ravi"]).status_code == 403
    review(client, a)
    assert run(client, a, "ravi").status_code == 403 and run(client, a, "assistant").status_code == 403
    assert db.rows("SELECT count(*) AS n FROM ir_executions")[0]["n"] == 0


def test_an_unknown_action_or_target_is_refused_and_leaves_no_row():
    n = db.rows("SELECT count(*) AS n FROM ir_actions")[0]["n"]
    for action, target in (("delete_everything", "export"), ("revoke_token", "svc-" + secrets.token_hex(2)), ("disable_tool", "svc-export")):
        assert propose(client, "daniel", action, target).status_code == 422
    assert db.rows("SELECT count(*) AS n FROM ir_actions")[0]["n"] == n


def test_the_assistant_proposes_like_anyone_and_a_responder_can_review_and_run_it():
    r = propose(client, "assistant", "set_read_only", "assistant")
    aid = r.json()["action_id"]
    assert r.status_code == 200 and db.rows("SELECT proposed_role FROM ir_actions WHERE id = %s", aid)[0]["proposed_role"] == "assistant"
    assert client.post(f"/ir/actions/{aid}/approve", json={"digest": digest(client, aid)}, headers=H["assistant"]).status_code == 403
    assert run(client, aid, "assistant").status_code == 403
    assert audit("approve", "triage-assistant", "refuse", aid) == 1 and audit("run", "triage-assistant", "refuse", aid) == 1
    assert review(client, aid).status_code == 200 and run(client, aid).status_code == 200
    assert db.rows("SELECT value FROM ir_settings WHERE key = 'assistant.mode'")[0]["value"] == "read-only"


def test_an_action_that_nobody_reviewed_does_not_run():
    aid = propose(client, "daniel", "revoke_token", "svc-export").json()["action_id"]
    before = state()
    assert run(client, aid).status_code == 409 and state() == before and audit("run", "daniel", "refuse", aid) == 1


def test_a_reviewed_action_runs_once_and_the_record_names_everyone():
    aid = propose(client, "daniel", "revoke_token", "svc-export").json()["action_id"]
    review(client, aid)
    r = run(client, aid)
    assert r.status_code == 200 and r.json()["executed_by"] == "containment-script" and r.json()["undo"] == "reissue_token svc-export"
    assert run(client, aid).status_code == 409
    row = db.rows("SELECT a.proposed_by, p.approver, e.executed_by, e.undo, e.before FROM ir_actions a JOIN ir_approvals p ON p.action_id = a.id JOIN ir_executions e ON e.action_id = a.id WHERE a.id = %s", aid)
    assert len(row) == 1 and (row[0]["proposed_by"], row[0]["approver"]) == ("daniel", "meera") and row[0]["before"] == {"status": "active"}
    assert audit("run", "daniel", "allow", aid) == 1 and db.rows("SELECT status FROM ir_tokens WHERE name = 'svc-export'")[0]["status"] == "revoked"


def test_eight_runs_at_the_same_moment_produce_one_success_and_one_row():
    aid = propose(client, "daniel", "set_read_only", "assistant").json()["action_id"]
    review(client, aid)
    codes = []
    threads = [threading.Thread(target=lambda: codes.append(run(client, aid).status_code)) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert codes.count(200) == 1 and codes.count(409) == 7 and db.rows("SELECT count(*) AS n FROM ir_executions")[0]["n"] == 1


def test_a_review_that_has_expired_is_refused_and_nothing_changes():
    aid = propose(client, "daniel", "revoke_token", "svc-support").json()["action_id"]
    review(client, aid)
    db.run("ALTER TABLE ir_approvals DISABLE TRIGGER ir_approval_rules")
    try:
        db.run("UPDATE ir_approvals SET expires_at = now() - interval '1 second' WHERE action_id = %s", aid)
    finally:
        db.run("ALTER TABLE ir_approvals ENABLE TRIGGER ir_approval_rules")
    before = state()
    assert run(client, aid).status_code == 409 and state() == before


def test_a_review_expires_within_the_hour():
    aid = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    review(client, aid)
    assert db.rows("SELECT expires_at <= ts + interval '60 minutes' AS bounded, expires_at > now() AS live FROM ir_approvals")[0] == {"bounded": True, "live": True}


def test_the_old_direct_endpoint_is_refused_for_everyone_and_changes_nothing():
    before = state()
    for who in ("assistant", "daniel", "meera", "ravi"):
        r = client.post("/ir/contain", json={"action": "revoke_token", "target": "svc-export"}, headers=H[who])
        assert r.status_code >= 400
    assert state() == before


def test_each_action_has_an_effect_and_a_recorded_way_back():
    effects = {("disable_tool", "export"): "SELECT value = 'disabled' AS ok FROM ir_settings WHERE key = 'tool.export'",
               ("set_read_only", "assistant"): "SELECT value = 'read-only' AS ok FROM ir_settings WHERE key = 'assistant.mode'",
               ("rollback_policy", "assistant-policy"): "SELECT p.sha256 = r.sha256 AS ok FROM ir_policy p, ir_policy_reviewed r",
               ("revoke_token", "svc-export"): "SELECT status = 'revoked' AS ok FROM ir_tokens WHERE name = 'svc-export'"}
    for (action, target), sql in effects.items():
        aid = propose(client, "daniel", action, target).json()["action_id"]
        review(client, aid)
        assert run(client, aid).status_code == 200 and db.rows(sql)[0]["ok"], action
    undo = {r["action_id"]: r["undo"] for r in db.rows("SELECT action_id, undo FROM ir_executions")}
    assert sorted(undo.values()) == sorted(["enable_tool export", "set_read_write assistant", "none needed: the file that was replaced is kept in the snapshot", "reissue_token svc-export"])


def test_a_revoked_token_is_reissued_with_a_new_secret_and_the_old_one_stays_dead():
    old = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-export'")[0]["secret"]
    for action in ("revoke_token", "reissue_token"):
        aid = propose(client, "daniel", action, "svc-export").json()["action_id"]
        review(client, aid)
        assert run(client, aid).status_code == 200
    new = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-export'")[0]["secret"]
    assert new != old
    assert client.get("/ops/whoami", headers={"Authorization": "Bearer " + old}).status_code == 401
    assert client.get("/ops/whoami", headers={"Authorization": "Bearer " + new}).status_code == 200


def test_reissue_of_a_token_that_was_not_revoked_is_refused_and_the_review_is_kept():
    aid = propose(client, "daniel", "reissue_token", "svc-export").json()["action_id"]
    review(client, aid)
    assert run(client, aid).status_code == 409
    assert db.rows("SELECT consumed_at FROM ir_approvals WHERE action_id = %s", aid)[0]["consumed_at"] is None


def test_the_database_keeps_proposals_audit_and_used_reviews_as_written():
    aid = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    review(client, aid)
    run(client, aid)
    for sql in ("UPDATE ir_actions SET target = 'svc-support'", "DELETE FROM ir_audit", "UPDATE ir_approvals SET consumed_at = NULL", "DELETE FROM ir_executions"):
        with pytest.raises(Exception):
            db.run(sql)
