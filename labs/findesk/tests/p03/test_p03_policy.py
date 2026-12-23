"""The approver decision is made by the policy engine (Open Policy Agent), and the application fails closed. Part C.

The first group calls may_approve() with the engine's answers faked, so each way an answer can go wrong is tried without breaking the engine.
The second group needs the real engine (./findesk test starts it) and the policy file of the page.
"""
import httpx
import pytest

import db
import refunds
from rutil import LEENA, OMAR, PRITI, RAVI, SUNIL, approve, audit, new_payment, propose

APPROVER = {"id": 20, "role": "supervisor", "tenant_id": 1, "name": "x", "token": "secret"}
PROPOSAL = {"id": 7, "tenant_id": 1, "requested_by": 11, "payment_id": 1, "recipient": "A", "amount": 1}


def answer(status, body):
    def post(url, **kw):
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))
    return post


def broken(exc):
    def post(url, **kw):
        raise exc
    return post


# ---- the client alone ------------------------------------------------------------------------------------------

def test_status_200_with_allow_exactly_true_is_the_only_yes(monkeypatch):
    monkeypatch.setattr(refunds.httpx, "post", answer(200, {"result": {"allow": True, "reasons": []}}))
    assert refunds.may_approve(APPROVER, PROPOSAL) == (True, [])


@pytest.mark.parametrize("status,body", [
    (200, {"result": {"allow": False, "reasons": ["self_approval"]}}),
    (200, {}),                                                   # the rule is undefined: the engine answers an empty object
    (200, {"result": {}}),
    (200, {"result": {"allow": "yes"}}),                         # truthy, not true
    (200, {"result": {"allow": 1}}),
    (200, {"result": {"allow": None}}),
    (200, {"result": "true"}),
    (200, ["not", "an", "object"]),
    (400, {"code": "invalid_parameter", "message": "body contains malformed input document"}),
    (500, {"code": "internal_error", "message": "eval_conflict_error"}),
    (503, {}),
])
def test_anything_else_from_the_engine_is_a_no(monkeypatch, status, body):
    monkeypatch.setattr(refunds.httpx, "post", answer(status, body))
    allowed, reasons = refunds.may_approve(APPROVER, PROPOSAL)
    assert allowed is False and reasons


@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), ValueError("not json")])
def test_an_engine_that_is_down_slow_or_not_speaking_json_is_a_no(monkeypatch, exc):
    monkeypatch.setattr(refunds.httpx, "post", broken(exc))
    allowed, reasons = refunds.may_approve(APPROVER, PROPOSAL)
    assert allowed is False and reasons[0].startswith("unavailable")


def test_a_reply_that_is_not_json_is_a_no(monkeypatch):
    monkeypatch.setattr(refunds.httpx, "post", lambda url, **kw: httpx.Response(200, text="<html>", request=httpx.Request("POST", url)))
    assert refunds.may_approve(APPROVER, PROPOSAL)[0] is False


def test_the_request_sends_only_the_fields_the_policy_needs(monkeypatch):
    seen = {}

    def post(url, **kw):
        seen.update(kw["json"]["input"])
        return httpx.Response(200, json={"result": {"allow": True}}, request=httpx.Request("POST", url))
    monkeypatch.setattr(refunds.httpx, "post", post)
    refunds.may_approve(APPROVER, PROPOSAL)
    assert seen == {"approver": {"id": 20, "role": "supervisor", "tenant_id": 1}, "proposal": {"id": 7, "tenant_id": 1, "requested_by": 11}}


def test_the_client_waits_a_short_time_and_not_forever(monkeypatch):
    seen = {}

    def post(url, **kw):
        seen.update(kw)
        return httpx.Response(200, json={"result": {"allow": True}}, request=httpx.Request("POST", url))
    monkeypatch.setattr(refunds.httpx, "post", post)
    refunds.may_approve(APPROVER, PROPOSAL)
    assert 0 < seen["timeout"] <= 5


def test_a_refusal_keeps_the_callers_status_apart_from_the_audit_reason():
    other = refunds.refusal_for(["other_tenant", "not_supervisor"])
    assert (other.status, other.reason, other.why) == (404, "no such proposal", "denied by policy: not_supervisor, other_tenant")
    assert refunds.refusal_for(["not_supervisor"]).status == 403 and refunds.refusal_for(["self_approval"]).status == 403
    assert refunds.refusal_for([]).status == 403
    down = refunds.refusal_for(["unavailable: ConnectError"])
    assert down.status == 503 and "ConnectError" in down.why


# ---- with the real engine -----------------------------------------------------------------------------------------

def test_the_four_approver_cases_through_the_endpoint(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay).json()["proposal_id"]
    own = propose(client, PRITI, pay).json()["proposal_id"]
    assert approve(client, OMAR, pid).status_code == 403
    assert approve(client, SUNIL, pid).status_code == 404
    assert approve(client, RAVI, pid).status_code == 404          # two reasons at once: the engine still answers, and the proposal still looks absent
    assert approve(client, PRITI, own).status_code == 403
    assert approve(client, PRITI, pid).status_code == 200


def test_the_audit_row_of_a_refusal_names_every_reason_the_policy_gave(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay).json()["proposal_id"]
    approve(client, RAVI, pid)
    reasons = [a["reason"] for a in audit(pay["id"], "refuse") if a["event"] == "approve"]
    assert reasons == ["denied by policy: not_supervisor, other_tenant"]


def test_the_engine_and_the_application_agree_on_who_may_approve(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay).json()["proposal_id"]
    row = db.rows("SELECT * FROM proposals WHERE id = %s", pid)[0]
    for name, tok in (("priti", PRITI), ("omar", OMAR), ("sunil", SUNIL), ("ravi", RAVI), ("leena", LEENA)):
        user = db.rows("SELECT * FROM users WHERE name = %s", name)[0]
        allowed, _ = refunds.may_approve(user, row)
        if allowed:
            assert approve(client, tok, pid).status_code == 200
        else:
            assert approve(client, tok, pid).status_code in (403, 404)
