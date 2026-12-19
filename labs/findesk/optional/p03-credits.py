"""Optional section of Project 03: a second action type, an account credit, with a different approval rule.

A small credit may be approved by a team lead or a supervisor. A large credit only by a supervisor. In both cases the approver
is of the same tenant and is not the person who asked, the approval is bound to the exact credit, expires, and works once.
"""
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

import refunddb as rdb
from refunds import Refused, action_of, digest_of, verified_user

router = APIRouter()
SMALL = 50000            # minor units: a credit up to this is small
MINUTES = 15


def may_approve(role, amount):
    """Which roles may approve a credit of this amount."""
    # p03 optional: edit here. Today any role may approve any credit.
    return True


class CreditRequest(BaseModel):
    account: str
    amount: int = Field(gt=0)


class CreditAct(BaseModel):
    request_id: int
    account: str
    amount: int = Field(gt=0)
    currency: str


def kind_action(tenant_id, account, amount, currency):
    return action_of(tenant_id, 0, account, amount, currency) | {"kind": "credit"}


def refuse(user, event, e, request_id):
    rdb.audit("owner", user["name"], event, "refuse", e.reason, tenant_id=user["tenant_id"], detail={"credit_request": request_id})
    raise HTTPException(e.status, e.reason)


@router.post("/credits/requests")
def request_credit(req: CreditRequest, authorization: str = Header(None)):
    user = verified_user(authorization)
    row = rdb.one("owner", "INSERT INTO credit_requests (tenant_id, requested_by, account, amount) VALUES (%s, %s, %s, %s) RETURNING id, currency",
                  user["tenant_id"], user["id"], req.account, req.amount)
    return {"request_id": row["id"], "currency": row["currency"]}


@router.post("/credits/requests/{request_id}/approve")
def approve_credit(request_id: int, authorization: str = Header(None)):
    user = verified_user(authorization)
    r = rdb.one("owner", "SELECT * FROM credit_requests WHERE id = %s", request_id)
    try:
        if r is None:
            raise Refused(404, "no such credit request")
        if r["approver_id"] is not None:
            raise Refused(409, "the credit request already has an approval")
        if user["tenant_id"] != r["tenant_id"]:
            raise Refused(403, "the credit request belongs to another tenant")
        if user["id"] == r["requested_by"]:
            raise Refused(403, "the person who asked may not approve their own request")
        if not may_approve(user["role"], r["amount"]):
            raise Refused(403, f"a {user['role']} may not approve a credit of {r['amount']}")
    except Refused as e:
        refuse(user, "approve_credit", e, request_id)
    digest = digest_of(kind_action(r["tenant_id"], r["account"], r["amount"], r["currency"]))
    row = rdb.one("owner", "UPDATE credit_requests SET approver_id = %s, digest = %s, expires_at = now() + make_interval(mins => %s) "
                  "WHERE id = %s AND approver_id IS NULL RETURNING id, expires_at", user["id"], digest, MINUTES, request_id)
    if row is None:
        refuse(user, "approve_credit", Refused(409, "the credit request already has an approval"), request_id)
    rdb.audit("owner", user["name"], "approve_credit", "allow", tenant_id=user["tenant_id"], detail={"credit_request": request_id})
    return {"request_id": request_id, "expires_at": row["expires_at"]}


@router.post("/credits/execute")
def execute_credit(req: CreditAct, authorization: str = Header(None)):
    user = verified_user(authorization)
    digest = digest_of(kind_action(user["tenant_id"], req.account, req.amount, req.currency))
    try:
        with rdb.connect("exec") as c:
            used = c.execute("UPDATE credit_requests SET consumed_at = now() WHERE id = %s AND tenant_id = %s AND digest = %s "
                             "AND consumed_at IS NULL AND expires_at > now() RETURNING id", (req.request_id, user["tenant_id"], digest)).fetchone()
            if used is None:
                raise Refused(409, "no unused, unexpired approval for exactly this credit")
            row = c.execute("INSERT INTO credits (tenant_id, request_id, account, amount, currency, created_by) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                            (user["tenant_id"], req.request_id, req.account, req.amount, req.currency, user["name"])).fetchone()
    except Refused as e:
        rdb.audit("exec", user["name"], "execute_credit", "refuse", e.reason, tenant_id=user["tenant_id"], detail={"credit_request": req.request_id})
        raise HTTPException(e.status, e.reason)
    rdb.audit("exec", user["name"], "execute_credit", "allow", tenant_id=user["tenant_id"], detail={"credit_request": req.request_id, "credit_id": row["id"]})
    return {"credit_id": row["id"], "amount": req.amount, "account": req.account}
