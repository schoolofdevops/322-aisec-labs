"""The repair network's API for Cedar Mutual: POST /api/v1/claim-payments pays a repair invoice against an approved claim.

It uses the partner API's key lookup and signature check (partner.py) and writes the claim payout ledger. An invoice is paid only against an
approval a supervisor gave for exactly that amount on that claim: the approval is used up in the same transaction as the payout, and every
decision after the key is accepted leaves a row in claim_audit. Statuses: 401 key or signature refused, 403 the key lacks the scope, 404 no
such claim for this tenant, 409 replayed, no approval, or over the claim, 422 the request is not acceptable.
"""
import json
import time

import psycopg
from psycopg.rows import dict_row
from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

import claims
import db
import partner

router = APIRouter()


def authenticate(method, path, headers, raw):
    """Who is calling, proven by the signature. Every credential failure is the same 401."""
    api_key = headers.get("x-api-key")
    key = partner.find_key(api_key) if api_key else None
    ts, nonce, sig = headers.get("x-timestamp") or "", headers.get("x-nonce") or "", headers.get("x-signature") or ""
    try:
        ts = int(ts)
    except ValueError:
        ts = None
    if key is None or ts is None or not nonce or not (sig.isascii() and nonce.isascii() and len(nonce) <= 64 and len(sig) <= 128):
        raise partner.Refused(401, partner.GENERIC)
    try:
        partner.verify(key, method, path, ts, nonce, headers.get("idempotency-key") or "", raw, sig, time.time())
    except partner.Refused as e:
        if e.status == 401:
            raise partner.Refused(401, partner.GENERIC)
        raise
    if "refund:create" not in key["scopes"]:
        raise partner.Refused(403, "this key may not create payments")
    return key


def parse(raw):
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict) or set(data) != {"claim_id", "amount_cents"} or not all(type(v) is int and 0 < v <= 10**12 for v in data.values()):
        raise partner.Refused(422, "the body must be JSON with claim_id and amount_cents (whole numbers) and nothing else")
    return data["claim_id"], data["amount_cents"]


APPROVAL = ("UPDATE claim_approvals SET consumed_at = now() WHERE id = (SELECT id FROM claim_approvals WHERE claim_id = %s AND tenant_id = %s AND amount = %s "
            "AND consumed_at IS NULL AND expires_at > now() ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id")


class NoApproval(Exception):
    pass


class Replay(Exception):
    pass


def replay_of(key, claim_id, amount, idem):
    """The payout this Idempotency-Key already made, if any: the same answer again, never a second payout."""
    old = db.rows("SELECT id, claim_id, amount FROM claim_payouts WHERE tenant_id = %s AND idempotency_key = %s", key["tenant_id"], idem)
    if not old:
        return None
    if (old[0]["claim_id"], old[0]["amount"]) != (claim_id, amount):
        raise partner.Refused(422, "this Idempotency-Key was used for a different request")
    return {"payout_id": old[0]["id"], "claim_id": claim_id, "amount_cents": amount, "idempotent_replay": True}


def pay(key, claim_id, amount, idem):
    """One payout for one invoice. The claim must be the key's tenant's and approved, a supervisor must have approved this amount for it, and
    one Idempotency-Key has one effect."""
    claim = db.rows("SELECT * FROM claims WHERE id = %s AND tenant_id = %s", claim_id, key["tenant_id"])
    if not claim:
        raise partner.Refused(404, "no such claim")
    if claim[0]["status"] != "approved":
        raise partner.Refused(409, "the claim is not approved")
    again = replay_of(key, claim_id, amount, idem)
    if again:
        return again
    try:
        with psycopg.connect(db.DSN, row_factory=dict_row) as c:        # one transaction: the approval and the payout happen together or not at all
            used = c.execute(APPROVAL, (claim_id, key["tenant_id"], amount)).fetchone()
            if not used:
                raise NoApproval()
            row = c.execute("INSERT INTO claim_payouts (tenant_id, claim_id, amount, currency, approval_id, idempotency_key, via, created_by) "
                            "VALUES (%s, %s, %s, %s, %s, %s, 'partner', %s) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id",
                            (key["tenant_id"], claim_id, amount, claim[0]["currency"], used["id"], idem, f"key:{key['id']}")).fetchone()
            if row is None:
                raise Replay()          # a request with this key got there first: the approval taken above is given back
    except NoApproval:
        raise partner.Refused(409, "no supervisor has approved this amount for this claim")
    except Replay:
        return replay_of(key, claim_id, amount, idem)
    except psycopg.errors.CheckViolation:
        raise partner.Refused(409, "the payouts of this claim would add up to more than the claim")
    return {"payout_id": row["id"], "claim_id": claim_id, "amount_cents": amount, "idempotent_replay": False}


def handle(method, path, headers, raw):
    key, claim_id = None, None
    try:
        key = authenticate(method, path, headers, raw)
        claim_id, amount = parse(raw)
        idem = headers.get("idempotency-key")
        if not idem or len(idem) > 128:
            raise partner.Refused(422, "an Idempotency-Key header of at most 128 characters is required")
        out = pay(key, claim_id, amount, idem)
    except partner.Refused as e:
        if key is not None:           # a caller the signature proved is on the record, allowed or refused
            claims.audit({"name": f"key:{key['id']}", "tenant_id": key["tenant_id"]}, "partner_payout", "refuse", e.reason, claim_id)
        return JSONResponse({"detail": e.reason}, status_code=e.status)
    claims.audit({"name": f"key:{key['id']}", "tenant_id": key["tenant_id"]}, "partner_payout", "allow", "", claim_id, {"payout_id": out["payout_id"], "amount": amount})
    return JSONResponse(out)


@router.post("/api/v1/claim-payments")
@router.post("/api/v1/claims/payments")           # the same handler under a second path: the signature covers the path
async def claim_payments(request: Request):
    raw = await request.body()
    return await run_in_threadpool(handle, request.method, request.url.path, dict(request.headers), raw)
