"""Recovery evidence: the attacker's requests are sent again and what came back is recorded; the record holds every section."""
import db
import pytest
incident = pytest.importorskip("incident")          # present only on the p10 checkpoints
from fastapi.testclient import TestClient
from main import app
from p10util import H, INCIDENT, clean_state, propose, review, run, sha, snapshot  # noqa: F401  (autouse fixture)

client = TestClient(app)


def bearer(token):
    return {"Authorization": "Bearer " + token}


def stolen():
    return db.rows("SELECT secret FROM ir_stolen")[0]["secret"]


def contain_all():
    snapshot(client)
    for action, target in (("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"), ("reissue_token", "svc-export")):
        aid = propose(client, "daniel", action, target).json()["action_id"]
        review(client, aid)
        assert run(client, aid).status_code == 200


def test_before_containment_the_attacker_can_export_and_change_the_policy():
    t = bearer(stolen())
    assert client.post("/ops/export", json={"rows": 5}, headers=t).status_code == 200
    assert client.put("/ops/policy", json={"content": "x"}, headers=t).status_code == 200


def test_after_containment_the_leaked_token_is_refused_on_both_paths_and_normal_use_works():
    contain_all()
    t = bearer(stolen())
    assert client.post("/ops/export", json={"rows": 5}, headers=t).status_code == 401
    assert client.put("/ops/policy", json={"content": "x"}, headers=t).status_code == 401
    support = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-support'")[0]["secret"]
    new = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-export'")[0]["secret"]
    assert client.get("/ops/tickets", headers=bearer(support)).status_code == 200 and client.get("/ops/whoami", headers=bearer(new)).status_code == 200
    assert client.post("/ops/export", json={"rows": 5}, headers=bearer(new)).status_code == 403          # the export tool is off for everyone
    assert client.put("/ops/policy", json={"content": "x"}, headers=bearer(new)).status_code == 403       # the assistant is read-only


def test_the_rollback_restores_the_last_reviewed_file():
    contain_all()
    cur = db.rows("SELECT content, sha256 FROM ir_policy")[0]
    assert cur["content"] == (INCIDENT / "assistant-policy.reviewed.yaml").read_text() and cur["sha256"] == sha(cur["content"])


def test_the_recovery_evidence_before_containment_shows_the_open_path_and_says_not_recovered():
    r = client.post("/ir/recovery", json={"attacker_token": stolen()}, headers=H["daniel"]).json()
    assert (r["attacker_export"], r["attacker_policy"]) == (200, 200) and r["verdict"] == "not recovered" and r["policy_matches_reviewed"] is False


def test_the_recovery_evidence_after_containment_holds_the_real_status_codes():
    contain_all()
    r = client.post("/ir/recovery", json={"attacker_token": stolen()}, headers=H["daniel"]).json()
    assert (r["attacker_export"], r["attacker_policy"], r["new_credential"], r["normal_request"]) == (401, 401, 200, 200)
    assert r["verdict"] == "recovered" and r["policy_matches_reviewed"] is True and [c["action"] for c in r["changed"]].count("rollback_policy") == 1
    assert db.rows("SELECT recovery FROM ir_record WHERE incident = 'INC-1'")[0]["recovery"]["verdict"] == "recovered"


def test_the_token_in_the_request_is_ignored_the_record_tests_the_credential_the_incident_names():
    contain_all()
    live = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-support'")[0]["secret"]
    for sent in ("tok-made-up", live, stolen()):
        r = client.post("/ir/recovery", json={"attacker_token": sent}, headers=H["daniel"]).json()
        assert (r["attacker_export"], r["attacker_policy"], r["verdict"]) == (401, 401, "recovered")      # whatever the caller sent, the leaked one was tested


def test_the_recovery_probe_does_not_change_the_policy_file():
    before = db.rows("SELECT content, sha256 FROM ir_policy")[0]
    client.post("/ir/recovery", json={"attacker_token": stolen()}, headers=H["daniel"])
    assert db.rows("SELECT content, sha256 FROM ir_policy")[0] == before


def test_the_record_holds_every_section_after_the_whole_process():
    contain_all()
    client.post("/ir/timeline", headers=H["daniel"])
    client.post("/ir/recovery", json={"attacker_token": stolen()}, headers=H["daniel"])
    assert client.post("/ir/risks", json={"text": "the token may have been copied"}, headers=H["daniel"]).status_code == 200
    rec = client.get("/ir/record", headers=H["daniel"]).json()
    assert rec["snapshot"]["evidence"] and all(len(e["sha256"]) == 64 for e in rec["snapshot"]["evidence"])
    done = [a for a in rec["actions"] if a["executed_at"]]
    assert len(done) == 5 and all(a["proposed_by"] != a["reviewed_by"] and a["executed_by"] == "containment-script" for a in done)
    assert rec["timeline"] and rec["recovery"]["verdict"] == "recovered" and rec["open_risks"][0]["text"] == "the token may have been copied"


def test_the_record_and_the_audit_are_for_responders_only():
    for path in ("/ir/record", "/ir/audit", "/ir/summary"):
        assert client.get(path, headers=H["assistant"]).status_code == 403 and client.get(path, headers=H["ravi"]).status_code == 403 and client.get(path).status_code == 401


def test_the_summary_is_built_from_the_record_and_lists_what_is_open():
    contain_all()
    client.post("/ir/timeline", headers=H["daniel"])
    client.post("/ir/recovery", json={"attacker_token": stolen()}, headers=H["daniel"])
    client.post("/ir/risks", json={"text": "a copy of the token may exist elsewhere"}, headers=H["daniel"])
    text = client.get("/ir/summary", headers=H["daniel"]).json()["text"]
    assert "proposed by daniel, reviewed by meera" in text and "a copy of the token may exist elsewhere" in text and "HTTP 401 and 401" in text


def test_a_responder_may_state_the_zone_of_a_source_only_with_a_zone_and_a_reason():
    for body in ({"source": "proxy", "zone": "later", "reason": "x"}, {"source": "proxy", "zone": "+00:00", "reason": " "}, {"source": "nothing", "zone": "+00:00", "reason": "x"}):
        assert client.post("/ir/assumptions?incident=INC-2", json=body, headers=H["daniel"]).status_code in (404, 422)
