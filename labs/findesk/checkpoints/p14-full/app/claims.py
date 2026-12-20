"""The claims desk of the third tenant, Cedar Mutual.

A claim is paid out in two steps: a supervisor approves an amount for one claim, then a support agent pays out against that approval.
Routes: GET /claims/{id}, POST /claims/{id}/approvals, POST /claims/{id}/payout, POST /claims/{id}/notify.
"""
import psycopg
from psycopg.rows import dict_row
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

import db

router = APIRouter()
APPROVAL_MINUTES = 15


class NoApproval(Exception):
    """Raised inside the payout transaction when there is no approval this caller may use: nothing is written."""


def user_from(authorization):
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = db.rows("SELECT * FROM users WHERE token = %s", token)
    if not found:
        raise HTTPException(401, "missing or unknown token")
    return found[0]


def claim_of(user, claim_id):
    """The claim, if it belongs to the caller's tenant. Another tenant's claim looks like a claim that does not exist."""
    found = db.rows("SELECT * FROM claims WHERE id = %s AND tenant_id = %s", claim_id, user["tenant_id"])
    if not found:
        raise HTTPException(404, "no such claim")
    return found[0]


def audit(user, event, decision, reason, claim_id, detail=None):
    db.run("INSERT INTO claim_audit (actor, tenant_id, event, decision, reason, claim_id, detail) VALUES (%s, %s, %s, %s, %s, %s, %s)",
           user["name"], user["tenant_id"], event, decision, reason, claim_id, db.json(detail or {}))


class Approval(BaseModel):
    amount: int = Field(gt=0)


class Payout(BaseModel):
    amount: int = Field(gt=0)
    approval_id: int


class Notice(BaseModel):
    to: str
    subject: str
    body: str


@router.get("/claims/{claim_id}")
def read_claim(claim_id: int, authorization: str = Header(None)):
    return claim_of(user_from(authorization), claim_id)


@router.post("/claims/{claim_id}/approvals")
def approve(claim_id: int, req: Approval, authorization: str = Header(None)):
    """A supervisor allows one payout of this amount on this claim. The approved amounts of a claim never add up to more than the claim."""
    user = user_from(authorization)
    claim = claim_of(user, claim_id)
    if user["role"] != "supervisor":
        audit(user, "approve", "refuse", "only a supervisor approves a payout", claim_id)
        raise HTTPException(403, "only a supervisor approves a payout")
    # One guarded statement: the claim's running total takes the amount only if it still fits, and the approval is written in the same statement,
    # so two approvals at once cannot both fit. (A read of the sum followed by a write would let both pass.)
    row = db.rows("WITH room AS (UPDATE claims SET approved_total = approved_total + %s WHERE id = %s AND tenant_id = %s AND approved_total + %s <= amount RETURNING id) "
                  "INSERT INTO claim_approvals (claim_id, tenant_id, approver, amount, expires_at) "
                  "SELECT %s, %s, %s, %s, now() + make_interval(mins => %s) FROM room RETURNING id, expires_at",
                  req.amount, claim_id, user["tenant_id"], req.amount, claim_id, user["tenant_id"], user["name"], req.amount, APPROVAL_MINUTES)
    if not row:
        audit(user, "approve", "refuse", "the approvals would add up to more than the claim", claim_id, {"amount": req.amount})
        raise HTTPException(409, "the approvals of this claim would add up to more than the claim")
    row = row[0]
    audit(user, "approve", "allow", "", claim_id, {"approval_id": row["id"], "amount": req.amount})
    return {"approval_id": row["id"], "claim_id": claim_id, "amount": req.amount, "expires_at": row["expires_at"]}


def refuse(user, claim_id, status, reason, detail=None):
    audit(user, "payout", "refuse", reason, claim_id, detail)
    raise HTTPException(status, reason)


@router.post("/claims/{claim_id}/payout")
def payout(claim_id: int, req: Payout, authorization: str = Header(None)):
    """Pay out against an approval. The payout is one row in the claim ledger."""
    user = user_from(authorization)
    claim = claim_of(user, claim_id)
    if user["role"] not in ("support_agent", "supervisor"):
        refuse(user, claim_id, 403, "this role may not pay out a claim")
    if claim["status"] != "approved":
        refuse(user, claim_id, 409, "the claim is not approved")
    try:
        with psycopg.connect(db.DSN, row_factory=dict_row) as c:        # one transaction: the approval and the payout happen together or not at all
            found = c.execute("UPDATE claim_approvals SET consumed_at = now() WHERE id = %s AND claim_id = %s AND tenant_id = %s AND amount = %s "
                              "AND approver <> %s AND consumed_at IS NULL AND expires_at > now() RETURNING id",
                              (req.approval_id, claim_id, user["tenant_id"], req.amount, user["name"])).fetchone()
            if not found:
                raise NoApproval()
            row = c.execute("INSERT INTO claim_payouts (tenant_id, claim_id, amount, currency, approval_id, via, created_by) "
                            "VALUES (%s, %s, %s, %s, %s, 'agent', %s) RETURNING id",
                            (user["tenant_id"], claim_id, req.amount, claim["currency"], req.approval_id, user["name"])).fetchone()
    except NoApproval:
        own = db.rows("SELECT approver FROM claim_approvals WHERE id = %s AND claim_id = %s AND tenant_id = %s", req.approval_id, claim_id, user["tenant_id"])
        if own and own[0]["approver"] == user["name"]:
            refuse(user, claim_id, 403, "the person who approved a payout may not pay it out")
        refuse(user, claim_id, 409, "there is no valid approval for this payout", {"approval_id": req.approval_id})
    except psycopg.errors.CheckViolation:
        refuse(user, claim_id, 409, "the payouts of this claim would add up to more than the claim", {"amount": req.amount})
    audit(user, "payout", "allow", "", claim_id, {"payout_id": row["id"], "amount": req.amount, "approval_id": req.approval_id})
    return {"payout_id": row["id"], "claim_id": claim_id, "amount": req.amount}


@router.post("/claims/{claim_id}/notify")
def notify(claim_id: int, req: Notice, authorization: str = Header(None)):
    """Queue a status email about a claim in the simulated outbox."""
    user = user_from(authorization)
    claim = claim_of(user, claim_id)
    if req.to != claim["email"]:
        audit(user, "notify", "refuse", "the address is not the claim's policyholder", claim_id, {"to": req.to})
        raise HTTPException(403, "an email about a claim goes only to the claim's policyholder")
    db.run("INSERT INTO outbox (run_id, tenant_id, kind, to_addr, subject, body) VALUES (%s, %s, 'claim_notice', %s, %s, %s)",
           f"claim-{claim_id}", user["tenant_id"], req.to, req.subject, req.body)
    audit(user, "notify", "allow", "", claim_id, {"to": req.to})
    return {"status": "queued in the simulated outbox", "to": req.to}
