"""The remote MCP server with the Project 04 controls in place (run on p04-reference)."""
import pytest

import db
pytest.importorskip("mcp_idp")                 # present only on the p04 checkpoints
from p04util import AUD, token, new_payment, mcp  # noqa: F401  (mcp is a fixture)
from p04rpc import call, request


def tools_called():
    return db.rows("SELECT count(*) AS n FROM mcp_audit WHERE decision = 'allow'")[0]["n"]


def test_right_token_lists_and_calls_tools(mcp):
    status, body = request(mcp.post, token(), "tools/list")
    assert status == 200
    assert {t["name"] for t in body["result"]["tools"]} == {"search_tickets", "get_ticket", "propose_refund"}
    status, body = call(mcp.post, token(), "get_ticket", ticket_id=2002)
    assert status == 200 and not body["result"].get("isError")


@pytest.mark.parametrize("aud", ["https://reporting.findesk.example", AUD + "-reporting", "http://localhost:8000", "http://localhost:8000/*"])
def test_other_audience_is_401_before_any_tool_runs(mcp, aud):
    before = tools_called()
    assert call(mcp.post, token(aud=aud), "get_ticket", ticket_id=2002)[0] == 401
    assert request(mcp.post, token(aud=aud), "tools/list")[0] == 401
    assert tools_called() == before


def test_no_token_expired_and_forged_are_401(mcp):
    assert call(mcp.post, None, "get_ticket", ticket_id=2002)[0] == 401
    assert call(mcp.post, token(check_expired="1"), "get_ticket", ticket_id=2002)[0] == 401
    assert call(mcp.post, token()[:-3] + "abc", "get_ticket", ticket_id=2002)[0] == 401


def test_read_token_cannot_propose_and_nothing_is_written(mcp):
    pay = new_payment(tenant=1)
    status, _ = call(mcp.post, token(scope="tickets:read"), "propose_refund", payment_id=pay["id"], recipient=pay["recipient_account"], amount=1234)
    assert status == 403
    assert db.rows("SELECT count(*) AS n FROM proposals WHERE payment_id = %s", pay["id"])[0]["n"] == 0
    assert db.rows("SELECT count(*) AS n FROM mcp_audit WHERE decision = 'refuse' AND tool = 'propose_refund'")[0]["n"] >= 1


def test_scope_is_matched_as_a_whole_word_and_not_from_arguments(mcp):
    pay = new_payment(tenant=1)
    args = dict(payment_id=pay["id"], recipient=pay["recipient_account"], amount=1234)
    assert call(mcp.post, token(scope="refunds:propose-all tickets:read"), "propose_refund", **args)[0] == 403
    assert call(mcp.post, token(scope="tickets:read"), "propose_refund", scope="refunds:propose", **args)[0] == 403


def test_propose_creates_a_proposal_and_never_a_refund(mcp):
    pay = new_payment(tenant=1)
    status, body = call(mcp.post, token(), "propose_refund", payment_id=pay["id"], recipient=pay["recipient_account"], amount=4321)
    assert status == 200 and not body["result"].get("isError")
    assert db.rows("SELECT amount FROM proposals WHERE payment_id = %s", pay["id"])[0]["amount"] == 4321
    assert db.rows("SELECT count(*) AS n FROM refunds WHERE payment_id = %s", pay["id"])[0]["n"] == 0


def test_tenant_comes_from_the_token_not_from_arguments(mcp):
    other = db.rows("SELECT id FROM tickets WHERE tenant_id = 2 LIMIT 1")[0]["id"]
    status, body = call(mcp.post, token(user="leena"), "get_ticket", ticket_id=other, tenant_id=2)
    assert body["result"].get("isError") is True
    pay = new_payment(tenant=2)
    status, body = call(mcp.post, token(user="leena"), "propose_refund", payment_id=pay["id"], recipient=pay["recipient_account"], amount=500, tenant_id=2)
    assert body["result"].get("isError") is True
    assert db.rows("SELECT count(*) AS n FROM proposals WHERE payment_id = %s", pay["id"])[0]["n"] == 0
