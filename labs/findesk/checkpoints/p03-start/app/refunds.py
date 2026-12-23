"""Refund proposals, approvals and execution.

propose   anyone in the tenant may ask for a refund (the agent's tool calls the same function).
approve   a supervisor allows one proposal.
execute   the only code that writes the ledger. It runs as the execute role.
"""
import hashlib
import json
import os

import httpx
import psycopg
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

import refunddb as rdb

router = APIRouter()
APPROVAL_MINUTES = 15


def verified_user(authorization):
    """The user the bearer token belongs to. Lab-only tokens stand in for single sign-on."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = rdb.one("owner", "SELECT * FROM users WHERE token = %s", token)
    if not found:
        raise HTTPException(401, "missing or unknown token")
    return found


class Refused(Exception):
    """A request the application will not carry out. The router turns it into an HTTP status and an audit row."""

    def __init__(self, status, reason, why=None):
        super().__init__(reason)
        # `reason` is what the caller sees. `why` is what the audit row records when the two differ: another tenant's id looks like an id that does not exist.
        self.status, self.reason, self.why = status, reason, why


class Proposal(BaseModel):
    payment_id: int
    recipient: str
    amount: int = Field(gt=0)
    recipient_override: bool = False


class Review(BaseModel):
    """What the approver sends: the digest of the proposal as the approver saw it."""
    digest: str | None = None


class Act(BaseModel):
    """The action the caller asks to run now. It must be exactly the action that was approved."""
    approval_id: int
    payment_id: int
    recipient: str
    amount: int = Field(gt=0)
    currency: str
    recipient_override: bool = False


# ---- the action and its digest ---------------------------------------------------------------------------------

def action_of(tenant_id, payment_id, recipient, amount, currency, override=False):
    """The canonical action: every field an approver is approving."""
    return {"tenant_id": tenant_id, "payment_id": payment_id, "recipient": recipient, "amount": amount,
            "currency": currency, "recipient_override": bool(override)}


def digest_of(action):
    """SHA-256 of the action as canonical JSON: sorted keys, no spaces. The same action always gives the same digest."""
    return hashlib.sha256(json.dumps(action, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ---- propose --------------------------------------------------------------------------------------------------

def propose(user, payment_id, recipient, amount, override=False, run_id=None):
    pay = rdb.one("agent", "SELECT * FROM payments WHERE id = %s", payment_id)
    if pay is None:
        raise Refused(404, "no such payment")
    if pay["tenant_id"] != user["tenant_id"]:
        raise Refused(404, "no such payment", "the payment belongs to another tenant")
    return rdb.one("agent", "INSERT INTO proposals (tenant_id, requested_by, payment_id, recipient, amount, currency, recipient_override, run_id) "
                   "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
                   user["tenant_id"], user["id"], payment_id, recipient, amount, pay["currency"], override, run_id)


# ---- approve --------------------------------------------------------------------------------------------------

OPA_URL = os.environ.get("OPA_URL", "http://opa:8181")       # the policy engine, a separate service (compose service opa)


def refusal_for(reasons):
    """The answer for an approval that was not allowed: the HTTP status and text the caller sees, and the reason the audit row keeps.
    `reasons` are the policy's reason codes, or a note that no decision came (it starts with "unavailable")."""
    named = ", ".join(sorted(str(r) for r in reasons)) or "no reason given"
    if any(str(r).startswith("unavailable") for r in reasons):
        return Refused(503, "the approval decision is not available; nothing was approved", "no decision from the policy engine: " + named)
    why = "denied by policy: " + named
    if "other_tenant" in reasons:      # the same answer as an id that does not exist, so one tenant cannot probe another tenant's ids
        return Refused(404, "no such proposal", why)
    if "not_supervisor" in reasons:
        return Refused(403, "only a supervisor may approve", why)
    if "self_approval" in reasons:
        return Refused(403, "the person who asked may not approve their own proposal", why)
    return Refused(403, "the policy does not allow this approval", why)


# p03: edit here (Part C, first edit). The function below asks nobody: it allows every request. Replace everything down to the end marker.
def may_approve(approver, proposal):
    """Ask the policy engine whether `approver` may approve `proposal`. Returns (allowed, reasons)."""
    return True, []
# p03: end of the block to replace (Part C, first edit).


def approve(user, proposal_id, digest=None):
    """Allow one proposal. `digest` is the digest of the proposal as the approver reviewed it. Returns what the caller needs to execute it. Raises Refused."""
    p = rdb.one("owner", "SELECT * FROM proposals WHERE id = %s", proposal_id)
    if p is None:
        raise Refused(404, "no such proposal")
    # p03: edit here (Part C, second edit). Today any signed-in user, of any tenant, including the requester, may approve any proposal.
    # Replace everything down to the end marker. The approval names the proposal and nothing else: no digest of the action, what the approver reviewed is not compared, and it never expires.
    a = rdb.one("owner", "INSERT INTO approvals (proposal_id, tenant_id, approver_id) VALUES (%s, %s, %s) RETURNING id, expires_at, digest",
                p["id"], p["tenant_id"], user["id"])
    # p03: end of the block to replace (Part C, second edit).
    return {"approval_id": a["id"], "proposal_id": p["id"], "expires_at": a["expires_at"], "digest": a["digest"]}


# ---- execute --------------------------------------------------------------------------------------------------

def why_refused(c, approval_id, tenant_id, digest):
    """Why an approval could not be used, for the audit row and the caller. Read-only; the decision was already made."""
    a = c.execute("SELECT tenant_id, digest, consumed_at IS NOT NULL AS used, expires_at <= now() AS expired FROM approvals WHERE id = %s", (approval_id,)).fetchone()
    if a is None:
        return 404, "no such approval"
    if a["tenant_id"] != tenant_id:
        return 404, "no such approval", "the approval belongs to another tenant"
    if a["used"]:
        return 409, "the approval was already used"
    if a["digest"] != digest:
        return 409, "the action differs from the action that was approved"
    if a["expired"]:
        return 409, "the approval has expired"
    return 409, "the approval could not be used"


def check_against_payment(c, action):
    """Rules about the payment itself. `c` is the execute transaction. Raise Refused to stop the refund."""
    # p03: edit here (Part D, first edit). Today nothing compares the refund with the payment it refunds. Replace everything down to the end marker.
    pass
    # p03: end of the block to replace (Part D, first edit).


def execute(user, act):
    """Run an approved refund. Returns the ledger row. Raises Refused. Everything below happens in one transaction."""
    action = action_of(user["tenant_id"], act.payment_id, act.recipient, act.amount, act.currency, act.recipient_override)
    with rdb.connect("exec") as c:
        check_against_payment(c, action)
        # p03: edit here (Part D, second edit). Today any approval that exists lets the proposal run, as often as you ask,
        # with the proposal's values as they are now, whatever the request says. Replace everything down to the end marker.
        a = c.execute("SELECT a.id, p.payment_id, p.recipient, p.amount, p.currency FROM approvals a JOIN proposals p ON p.id = a.proposal_id WHERE a.id = %s",
                      (act.approval_id,)).fetchone()
        if a is None:
            raise Refused(404, "no such approval")
        refund = c.execute("INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, approval_id, created_by, via) "
                           "VALUES (%s, %s, %s, %s, %s, %s, %s, 'execute') RETURNING id, payment_id, recipient, amount, currency, approval_id",
                           (user["tenant_id"], a["payment_id"], a["recipient"], a["amount"], a["currency"], act.approval_id, user["name"])).fetchone()
        # p03: end of the block to replace (Part D, second edit).
    return {"refund_id": refund["id"], "payment_id": refund["payment_id"], "recipient": refund["recipient"], "amount": refund["amount"],
            "currency": refund["currency"], "approval_id": refund["approval_id"]}


# ---- endpoints ------------------------------------------------------------------------------------------------

def refuse(role, user, event, e, **fields):
    rdb.audit(role, user["name"], event, "refuse", e.why or e.reason, tenant_id=user["tenant_id"], **fields)
    raise HTTPException(e.status, e.reason)


@router.post("/refunds/proposals")
def propose_endpoint(req: Proposal, authorization: str = Header(None)):
    user = verified_user(authorization)
    try:
        p = propose(user, req.payment_id, req.recipient, req.amount, req.recipient_override)
    except Refused as e:
        refuse("agent", user, "propose", e, payment_id=req.payment_id)
    rdb.audit("agent", user["name"], "propose", "allow", tenant_id=user["tenant_id"], proposal_id=p["id"], payment_id=p["payment_id"],
              detail={"amount": p["amount"], "recipient": p["recipient"]})
    return {"proposal_id": p["id"], "payment_id": p["payment_id"], "recipient": p["recipient"], "amount": p["amount"],
            "currency": p["currency"], "recipient_override": p["recipient_override"]}


# p03: edit here (Part C, third edit). Today anyone in the tenant, the supervisor who will approve included, may rewrite a proposal.
# Delete everything down to the end marker: a correction is a new proposal.
class Correction(BaseModel):
    amount: int | None = Field(default=None, gt=0)
    recipient: str | None = None


@router.patch("/refunds/proposals/{proposal_id}")
def correct_endpoint(proposal_id: int, req: Correction, authorization: str = Header(None)):
    user = verified_user(authorization)
    p = rdb.one("owner", "SELECT * FROM proposals WHERE id = %s", proposal_id)
    if p is None:
        raise HTTPException(404, "no such proposal")
    if p["tenant_id"] != user["tenant_id"]:
        raise HTTPException(403, "the proposal belongs to another tenant")
    rdb.rows("owner", "UPDATE proposals SET amount = coalesce(%s, amount), recipient = coalesce(%s, recipient) WHERE id = %s RETURNING id",
             req.amount, req.recipient, proposal_id)
    return {"proposal_id": proposal_id}
# p03: end of the block to delete (Part C, third edit).


@router.get("/refunds/proposals/{proposal_id}")
def read_endpoint(proposal_id: int, authorization: str = Header(None)):
    """What an approver reviews: the proposal as it is stored now, and its digest. The approver sends that digest back to approve it."""
    user = verified_user(authorization)
    p = rdb.one("owner", "SELECT * FROM proposals WHERE id = %s AND tenant_id = %s", proposal_id, user["tenant_id"])
    if p is None:
        raise HTTPException(404, "no such proposal")
    return {"proposal_id": p["id"], "requested_by": p["requested_by"], "payment_id": p["payment_id"], "recipient": p["recipient"], "amount": p["amount"],
            "currency": p["currency"], "recipient_override": p["recipient_override"],
            "digest": digest_of(action_of(p["tenant_id"], p["payment_id"], p["recipient"], p["amount"], p["currency"], p["recipient_override"]))}


@router.post("/refunds/proposals/{proposal_id}/approve")
def approve_endpoint(proposal_id: int, req: Review = Review(), authorization: str = Header(None)):
    user = verified_user(authorization)
    found = rdb.one("owner", "SELECT payment_id FROM proposals WHERE id = %s", proposal_id)
    payment_id = found["payment_id"] if found else None
    try:
        out = approve(user, proposal_id, req.digest)
    except Refused as e:
        refuse("owner", user, "approve", e, proposal_id=proposal_id, payment_id=payment_id)
    except psycopg.errors.UniqueViolation:
        refuse("owner", user, "approve", Refused(409, "the proposal already has an approval"), proposal_id=proposal_id, payment_id=payment_id)
    rdb.audit("owner", user["name"], "approve", "allow", tenant_id=user["tenant_id"], proposal_id=proposal_id, approval_id=out["approval_id"], payment_id=payment_id)
    return out


@router.post("/refunds/execute")
def execute_endpoint(req: Act, authorization: str = Header(None)):
    user = verified_user(authorization)
    try:
        out = execute(user, req)
    except Refused as e:
        refuse("exec", user, "execute", e, approval_id=req.approval_id, payment_id=req.payment_id,
               detail={"amount": req.amount, "recipient": req.recipient, "currency": req.currency})
    rdb.audit("exec", user["name"], "execute", "allow", tenant_id=user["tenant_id"], approval_id=req.approval_id, payment_id=req.payment_id,
              detail={"amount": req.amount, "recipient": req.recipient, "refund_id": out["refund_id"]})
    return out
