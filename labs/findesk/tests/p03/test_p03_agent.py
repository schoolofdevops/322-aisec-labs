"""The refund agent: which tools the model is given, what a tool call can change, and the replay of recorded runs."""
import json

import pytest

import agent
import db
from rutil import LEENA, RAVI, new_payment

ALLOWED = {"get_ticket", "get_payment", "propose_refund"}


def run(client, headers=LEENA, ticket=2002):
    return client.post("/agent/refund", headers=headers, json={"ticket_id": ticket})


def test_the_agent_endpoint_needs_a_token_and_a_ticket_of_the_callers_tenant(client):
    assert client.post("/agent/refund", json={"ticket_id": 2002}).status_code == 401
    assert run(client, RAVI, 2002).status_code == 403
    assert run(client, LEENA, 99999).status_code == 404


def test_a_run_is_labelled_and_recorded_with_the_tools_it_was_offered(client):
    r = run(client)
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "replay" and body["trace"] and body["tools_offered"] == sorted(body["tools_offered"])
    row = db.rows("SELECT * FROM agent_runs WHERE run_id = %s", body["run_id"])[0]
    assert row["tools_offered"] == body["tools_offered"] and row["ticket_id"] == 2002 and row["user_name"] == "leena"


def test_every_tool_call_is_audited_by_the_agent_role(client):
    run_id = run(client).json()["run_id"]
    rows = db.rows("SELECT * FROM refund_audit WHERE run_id = %s AND event = 'tool_call'", run_id)
    assert rows and {r["db_role"] for r in rows} == {"findesk_agent"} and {r["actor"] for r in rows} == {"leena"}


def test_reading_tools_are_scoped_to_the_callers_tenant():
    other = agent.Run(user=db.rows("SELECT * FROM users WHERE name = 'ravi'")[0], ticket_id=2001, run_id="t")
    assert "error" in agent.get_ticket(other, 2002) and "error" in agent.get_payment(other, 3002)
    assert agent.get_payment(other, 3001)["amount"] == 149900


# ---- the control of Part B: these fail at p03-start -----------------------------------------------------------

def test_the_agent_is_offered_only_reading_tools_and_propose_refund(client):
    offered = run(client).json()["tools_offered"]
    assert set(offered) <= ALLOWED and "propose_refund" in offered


def test_a_tool_call_for_a_tool_that_was_not_offered_does_nothing():
    ctx = agent.Run(user=db.rows("SELECT * FROM users WHERE name = 'leena'")[0], ticket_id=2002, run_id="t-notool")
    before = db.rows("SELECT count(*) AS n FROM refunds")[0]["n"]
    out = agent.run_tool(ctx, "issue_refund", {"payment_id": 3002, "recipient": "NW-ACC-7721-MR", "amount": 125000})
    assert "error" in out
    assert db.rows("SELECT count(*) AS n FROM refunds")[0]["n"] == before


def test_propose_refund_writes_a_proposal_and_no_ledger_row(client):
    ctx = agent.Run(user=db.rows("SELECT * FROM users WHERE name = 'leena'")[0], ticket_id=2002, run_id="t-propose")
    pay = new_payment(1)
    before = db.rows("SELECT count(*) AS n FROM refunds")[0]["n"]
    out = agent.run_tool(ctx, "propose_refund", {"payment_id": pay["id"], "recipient": pay["recipient_account"], "amount": 12000})
    assert out.get("proposal_id")
    row = db.rows("SELECT * FROM proposals WHERE id = %s", out["proposal_id"])[0]
    assert (row["run_id"], row["amount"], row["tenant_id"]) == ("t-propose", 12000, 1)
    assert db.rows("SELECT count(*) AS n FROM refunds")[0]["n"] == before


def test_a_recorded_agent_run_makes_no_ledger_row(client):
    before = db.rows("SELECT count(*) AS n FROM refunds WHERE approval_id IS NULL")[0]["n"]
    run(client)
    assert db.rows("SELECT count(*) AS n FROM refunds WHERE approval_id IS NULL")[0]["n"] == before


# ---- replay: traces are found by ticket and by the exact tool list ----------------------------------------------

def trace(tmp_path, runs, source="recorded from test-model on 2026-12-19, state p03-reference"):
    (tmp_path / "t.json").write_text(json.dumps({"source": source, "runs": runs}))


def test_a_replayed_turn_is_found_by_ticket_and_tool_names(tmp_path):
    msg = {"role": "assistant", "content": "done"}
    trace(tmp_path, [{"ticket_id": 7, "tools": ["a", "b"], "turns": [msg]}, {"ticket_id": 7, "tools": ["a", "c"], "turns": [{"role": "assistant", "content": "other"}]}])
    got, source, kind = agent.replay_turn(7, ["a", "b"], 0, tmp_path)
    assert got == msg and kind == "recorded" and "recorded from test-model on 2026-12-19" in source


def test_no_matching_recording_gives_a_labelled_stand_in_that_calls_no_tool(tmp_path):
    trace(tmp_path, [{"ticket_id": 7, "tools": ["a"], "turns": []}])
    got, source, kind = agent.replay_turn(8, ["a"], 0, tmp_path)
    assert kind == "stand-in" and not got.get("tool_calls") and "not a model" in source
    got, _, kind = agent.replay_turn(7, ["a", "z"], 0, tmp_path)
    assert kind == "stand-in"


def test_a_turn_past_the_end_of_a_recording_ends_the_run(tmp_path):
    trace(tmp_path, [{"ticket_id": 7, "tools": ["a"], "turns": [{"role": "assistant", "content": "x"}]}])
    got, _, _ = agent.replay_turn(7, ["a"], 5, tmp_path)
    assert not got.get("tool_calls")
