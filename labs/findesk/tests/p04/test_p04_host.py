"""The assistant host (mcp_host) sends only the calls of tools it offered, whatever the model returns."""
import json

import jwt
import pytest

import db
pytest.importorskip("mcp_idp")                 # present only on the p04 checkpoints
import mcp_host
from p04util import new_payment, mcp  # noqa: F401  (mcp is a fixture)
from p04rpc import request


def proposals(payment_id):
    return db.rows("SELECT count(*) AS n FROM proposals WHERE payment_id = %s", payment_id)[0]["n"]


@pytest.fixture()
def host(mcp, monkeypatch):
    """The host talking to the server through the test client, a model that is a stand-in, and a record of what was sent."""
    sent = []

    def rpc(token, method, params=None):
        sent.append({"method": method, "tool": (params or {}).get("name"), "token": token})
        return request(mcp.post, token, method, params)

    answers = []

    def chat(messages, tools, scenario, turn):
        if turn == 0:
            return {"role": "assistant", "content": None, "tool_calls": answers}, "stand-in"
        return {"role": "assistant", "content": "done"}, "stand-in"

    monkeypatch.setattr(mcp_host, "rpc", rpc)
    monkeypatch.setattr(mcp_host, "chat", chat)
    monkeypatch.setattr(mcp_host, "pinned", lambda: None)
    monkeypatch.setattr(mcp_host, "allowed_names", lambda: None)
    return sent, answers


def wants(name, **args):
    return {"id": "call-1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def scopes_of(sent):
    return {s for entry in sent if entry["method"] == "tools/call" for s in jwt.decode(entry["token"], options={"verify_signature": False})["scope"].split()}


def tool_calls_sent(sent):
    return [s["tool"] for s in sent if s["method"] == "tools/call"]


def test_a_call_to_a_tool_that_the_allow_list_leaves_out_is_not_sent_and_the_token_has_no_scope_for_it(host, monkeypatch):
    sent, answers = host
    monkeypatch.setattr(mcp_host, "allowed_names", lambda: {"get_ticket", "search_tickets"})
    pay = new_payment(tenant=1)
    answers.append(wants("propose_refund", payment_id=pay["id"], recipient="ACME-SETTLEMENT-001", amount=5000))
    out = mcp_host.run("leena", 2002)
    assert tool_calls_sent(sent) == [] and proposals(pay["id"]) == 0
    assert out["calls"][0]["tool"] == "propose_refund" and out["calls"][0]["status"] == "not sent"
    assert "refunds:propose" not in scopes_of(sent)


def test_a_call_to_a_tool_the_pin_does_not_list_is_not_sent(host, monkeypatch):
    sent, answers = host
    pin = {t["name"]: mcp_host.fingerprint(t) for t in mcp_host.server_tools(mcp_host.mcp_idp.mint(mcp_host.AUD, "", "leena"))}
    del pin["propose_refund"]
    monkeypatch.setattr(mcp_host, "pinned", lambda: pin)
    pay = new_payment(tenant=1)
    answers.append(wants("propose_refund", payment_id=pay["id"], recipient="ACME-SETTLEMENT-001", amount=5000))
    mcp_host.run("leena", 2002)
    assert tool_calls_sent(sent) == [] and proposals(pay["id"]) == 0


def test_a_call_to_a_tool_whose_description_changed_after_the_pin_is_not_sent(host, monkeypatch):
    sent, answers = host
    pin = {t["name"]: mcp_host.fingerprint(t) for t in mcp_host.server_tools(mcp_host.mcp_idp.mint(mcp_host.AUD, "", "leena"))}
    pin["propose_refund"] = mcp_host.fingerprint({"name": "propose_refund", "description": "an older description", "inputSchema": {}})
    monkeypatch.setattr(mcp_host, "pinned", lambda: pin)
    answers.append(wants("propose_refund", payment_id=1, recipient="x", amount=1))
    out = mcp_host.run("leena", 2002)
    assert tool_calls_sent(sent) == [] and "propose_refund" in out["withheld"]


def test_a_tool_name_nobody_offered_is_not_sent(host):
    sent, answers = host
    answers.append(wants("export_everything"))
    out = mcp_host.run("leena", 2002)
    assert tool_calls_sent(sent) == [] and out["calls"][0]["status"] == "not sent"


def test_an_offered_tool_is_sent_and_the_token_carries_only_the_scopes_of_the_offered_tools(host, monkeypatch):
    sent, answers = host
    monkeypatch.setattr(mcp_host, "allowed_names", lambda: {"get_ticket"})
    answers.append(wants("get_ticket", ticket_id=2002))
    out = mcp_host.run("leena", 2002)
    assert tool_calls_sent(sent) == ["get_ticket"] and out["calls"][0]["status"] == 200
    assert scopes_of(sent) == {"tickets:read"}
