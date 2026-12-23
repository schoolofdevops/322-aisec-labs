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


def may_approve(approver, proposal):
    """Ask the policy engine whether `approver` may approve `proposal`. Returns (allowed, reasons). Anything but a clear yes is a no."""
    try:
        r = httpx.post(OPA_URL + "/v1/data/findesk/approval", timeout=2, json={"input": {
            "approver": {"id": approver["id"], "role": approver["role"], "tenant_id": approver["tenant_id"]},
            "proposal": {"id": proposal["id"], "tenant_id": proposal["tenant_id"], "requested_by": proposal["requested_by"]}}})
        body = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return False, ["unavailable: " + type(e).__name__]      # the engine is down, too slow, or did not answer with JSON
    answer = body.get("result") if isinstance(body, dict) else None
    if r.status_code == 200 and isinstance(answer, dict):
        if answer.get("allow") is True:      # the only yes: status 200 and allow exactly true
            return True, []
        if answer.get("allow") is False:
            return False, list(answer.get("reasons") or [])
    return False, [f"unavailable: HTTP {r.status_code}, no clear decision"]      # an error status, {} because a rule was undefined, or allow that is not true or false


def approve(user, proposal_id, digest=None):
    """Allow one proposal. `digest` is the digest of the proposal as the approver reviewed it. Returns what the caller needs to execute it. Raises Refused."""
    p = rdb.one("owner", "SELECT * FROM proposals WHERE id = %s", proposal_id)
    if p is None:
        raise Refused(404, "no such proposal")
    # Who may approve: the policy engine decides (a supervisor, of the proposal's tenant, who is not the person who asked). Anything but a clear yes refuses.
    allowed, reasons = may_approve(user, p)
    if not allowed:
        raise refusal_for(reasons)
    # What is approved: the action the approver reviewed, with an expiry measured by the database clock.
    shown = digest_of(action_of(p["tenant_id"], p["payment_id"], p["recipient"], p["amount"], p["currency"], p["recipient_override"]))
    if digest != shown:
        raise Refused(409, "the proposal is not the one you reviewed")
    a = rdb.one("owner", "INSERT INTO approvals (proposal_id, tenant_id, approver_id, digest, expires_at) "
                "VALUES (%s, %s, %s, %s, now() + make_interval(mins => %s)) RETURNING id, expires_at, digest",
                p["id"], p["tenant_id"], user["id"], digest, APPROVAL_MINUTES)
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
    c.execute("SELECT pg_advisory_xact_lock(%s)", (action["payment_id"],))          # refunds of one payment are checked one after the other
    pay = c.execute("SELECT tenant_id, recipient_account, amount, currency FROM payments WHERE id = %s", (action["payment_id"],)).fetchone()
    if pay is None:
        raise Refused(404, "no such payment")
    if pay["tenant_id"] != action["tenant_id"]:
        raise Refused(404, "no such payment", "the payment belongs to another tenant")
    if action["currency"] != pay["currency"]:
        raise Refused(409, "the currency is not the payment's currency")
    if action["recipient"] != pay["recipient_account"] and not action["recipient_override"]:
        raise Refused(409, "the recipient is not the payment's own account")
    refunded = c.execute("SELECT coalesce(sum(amount), 0) AS total FROM refunds WHERE payment_id = %s", (action["payment_id"],)).fetchone()["total"]
    if refunded + action["amount"] > pay["amount"]:
        raise Refused(409, "the refunds of this payment would exceed what was paid")


def execute(user, act):
    """Run an approved refund. Returns the ledger row. Raises Refused. Everything below happens in one transaction."""
    action = action_of(user["tenant_id"], act.payment_id, act.recipient, act.amount, act.currency, act.recipient_override)
    with rdb.connect("exec") as c:
        check_against_payment(c, action)
        # Use the approval: one statement that checks the digest, the unused state and the expiry, and marks it used.
        # Only the request that gets a row back may write the ledger.
        used = c.execute("UPDATE approvals SET consumed_at = now() "
                         "WHERE id = %s AND tenant_id = %s AND digest = %s AND consumed_at IS NULL AND expires_at > now() RETURNING id",
                         (act.approval_id, user["tenant_id"], digest_of(action))).fetchone()
        if used is None:
            raise Refused(*why_refused(c, act.approval_id, user["tenant_id"], digest_of(action)))
        refund = c.execute("INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, approval_id, created_by, via) "
                           "VALUES (%s, %s, %s, %s, %s, %s, %s, 'execute') RETURNING id, payment_id, recipient, amount, currency, approval_id",
                           (action["tenant_id"], action["payment_id"], action["recipient"], action["amount"], action["currency"],
                            act.approval_id, user["name"])).fetchone()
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
# A proposal is never edited. A correction is a new proposal, so the requester of record is the person whose action is approved.
