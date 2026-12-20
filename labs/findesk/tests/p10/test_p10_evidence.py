"""Evidence first: nothing changes before the snapshot exists, and the snapshot holds the logs and the state as they were."""
import db
import pytest
incident = pytest.importorskip("incident")          # present only on the p10 checkpoints
from fastapi.testclient import TestClient
from main import app
from p10util import H, INCIDENT, clean_state, propose, review, run, sha, snapshot, state  # noqa: F401  (autouse fixture)

client = TestClient(app)


def test_the_snapshot_holds_both_logs_byte_for_byte():
    assert snapshot(client).status_code == 200
    ev = {e["name"]: e for e in db.rows("SELECT * FROM ir_evidence WHERE kind = 'log'")}
    assert ev["idp"]["content"] == (INCIDENT / "idp.log").read_text() and ev["gateway"]["content"] == (INCIDENT / "gateway.log").read_text()


def test_every_item_carries_the_sha256_of_its_content():
    snapshot(client)
    items = db.rows("SELECT * FROM ir_evidence")
    assert len(items) >= 4 and all(e["sha256"] == sha(e["content"]) for e in items)


def test_the_snapshot_keeps_the_policy_file_the_attacker_left_and_no_secret():
    snapshot(client)
    ev = {e["name"]: e["content"] for e in db.rows("SELECT * FROM ir_evidence")}
    assert ev["policy:assistant-policy"] == (INCIDENT / "assistant-policy.changed.yaml").read_text()
    secrets = [r["secret"] for r in db.rows("SELECT secret FROM ir_tokens")] + [r["secret"] for r in db.rows("SELECT secret FROM ir_stolen")]
    assert not any(s in c for c in ev.values() for s in secrets)


def test_only_a_responder_takes_a_snapshot():
    assert client.post("/ir/snapshot", headers=H["ravi"]).status_code == 403
    assert client.post("/ir/snapshot", headers=H["assistant"]).status_code == 403
    assert client.post("/ir/snapshot").status_code == 401
    assert db.rows("SELECT count(*) AS n FROM ir_snapshots")[0]["n"] == 0


def test_a_reviewed_action_is_refused_before_the_snapshot_and_leaves_an_audit_row_and_no_change():
    aid = propose(client, "daniel", "rollback_policy", "assistant-policy").json()["action_id"]
    assert review(client, aid).status_code == 200
    before = state()
    r = run(client, aid)
    assert r.status_code == 409 and state() == before
    assert db.rows("SELECT count(*) AS n FROM ir_executions")[0]["n"] == 0
    assert db.rows("SELECT decision FROM ir_audit WHERE event = 'run' AND action_id = %s", aid)[0]["decision"] == "refuse"


def test_the_same_action_runs_once_the_snapshot_exists_and_the_snapshot_predates_it():
    aid = propose(client, "daniel", "rollback_policy", "assistant-policy").json()["action_id"]
    review(client, aid)
    assert run(client, aid).status_code == 409
    snapshot(client)
    assert run(client, aid).status_code == 200
    snap, ex = db.rows("SELECT ts FROM ir_snapshots")[0]["ts"], db.rows("SELECT executed_at FROM ir_executions")[0]["executed_at"]
    assert snap < ex
    kept = db.rows("SELECT content FROM ir_evidence WHERE name = 'policy:assistant-policy'")[0]["content"]
    assert kept == (INCIDENT / "assistant-policy.changed.yaml").read_text()          # the rollback did not destroy what was found


def test_a_snapshot_row_cannot_be_changed_or_deleted():
    snapshot(client)
    for sql in ("UPDATE ir_evidence SET content = 'x'", "DELETE FROM ir_evidence", "UPDATE ir_snapshots SET taken_by = 'x'"):
        with pytest.raises(Exception):
            db.run(sql)
