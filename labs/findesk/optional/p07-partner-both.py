"""The partner refund API: POST /api/v1/refunds, called by a partner's program with an API key.

It is a separate path from the Project 03 agent: a partner refund is a refund inside the limit the tenant agreed with the partner
(up to the payment, to the payment's own account, in its own currency), recorded with the API key as the actor. Anything else
(another recipient, an agent's request) still goes through the Project 03 proposal and approval path. The partner path has its own tables (partner_refunds, partner_payments) and its own database
role; it only reads the Project 03 ledger, to count what the agent path has already refunded against the limit.

Each request carries: X-Api-Key, X-Timestamp, X-Nonce, X-Signature and Idempotency-Key. Statuses:
401 key or signature refused (one answer for every credential failure), 403 the key lacks the scope, 404 no such payment (for this tenant),
409 over the limit, replayed, or refused by a rule of the database, 422 the request is well formed but its values are not acceptable, 429 too many requests.
"""
import hashlib
import hmac
import json
import os
import re
import time

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

import partnerdb as pdb

router = APIRouter()
ENV = os.environ.get("PARTNER_ENV", "production")      # the environment this server runs in: set by the deployment, never by a request
WINDOW = 300                                            # seconds a signed request stays acceptable
RATE_LIMIT = 300                                        # requests per key per minute (used by the optional rate limit)


GENERIC = "the API key or signature was refused"       # the one answer to every credential failure: a caller learns nothing about which part failed


class Refused(Exception):
    def __init__(self, status, reason, key=None):
        super().__init__(reason)
        self.status, self.reason, self.key = status, reason, key


def hash_key(api_key):
    return hashlib.sha256(api_key.encode()).hexdigest()


def digest_of(payload):
    """A short value computed from the request's meaning: the same payment and amount always give the same digest."""
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# --- p07 step 3 begin: Step 3: find the key in this environment
def find_key(api_key):
    """The key row for this API key in THIS environment, or None."""
    return pdb.one("SELECT id, tenant_id, scopes, signing_secret, limit_pct FROM partner_key(%s, %s)", (hash_key(api_key), ENV))
# --- p07 step 3 end


def sign(secret, method, path, ts, nonce, idem, body):
    """HMAC-SHA256 over the method, path, timestamp, nonce, idempotency key and a digest of the body, joined by newlines. The partner's client computes it the same way."""
    text = f"{method}\n{path}\n{ts}\n{nonce}\n{idem}\n{hashlib.sha256(body).hexdigest()}"
    return hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()


# --- p07 step 9 begin: Step 9: verify the request
def verify(key, method, path, ts, nonce, idem, body, sig, now):
    """Refuse a request that is stale, forged or already used. Raises Refused."""
    if abs(now - ts) > WINDOW:
        raise Refused(401, "stale request")
    if not hmac.compare_digest(sig, sign(key["signing_secret"], method, path, ts, nonce, idem, body)):
        raise Refused(401, "bad signature")
    if not pdb.remember_nonce(key["id"], nonce):
        raise Refused(409, "replayed request")
# --- p07 step 9 end


# --- p07 step 4 begin: Step 4: tenant, idempotency key and limit
def find_payment(c, key, payment_id):
    """The payment to refund, or None. The key's tenant is in the query: another tenant's payment is simply not found."""
    return c.execute("SELECT currency, recipient_account, amount FROM payments WHERE id = %s AND tenant_id = %s", (payment_id, key["tenant_id"])).fetchone()


def write_refund(c, key, pay, payment_id, amount, idem, digest):
    """Insert the refund with its idempotency key. No row back means the key was already used."""
    return c.execute("INSERT INTO partner_refunds (tenant_id, payment_id, recipient, amount, currency, key_id, idempotency_key, request_digest) "
                     "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id",
                     (key["tenant_id"], payment_id, pay["recipient_account"], amount, pay["currency"], key["id"], idem, digest)).fetchone()


def within_limit(c, key, payment_id, amount):
    """Add the amount to the payment's partner total, only if the payment still covers it. The limit is in the WHERE of one statement."""
    return c.execute("UPDATE partner_payments SET refunded_cents = refunded_cents + %s WHERE payment_id = %s AND tenant_id = %s "
                     "AND refunded_cents + %s <= amount * %s / 100 RETURNING payment_id", (amount, payment_id, key["tenant_id"], amount, key["limit_pct"])).fetchone() is not None
# --- p07 step 4 end


# --- p07 step rate begin: Optional: the rate limit
def rate_check(key):
    """The brake: refuse a key that sends more than RATE_LIMIT requests in a minute. Counts the nonces stored for the key."""
    if pdb.requests_in_last_minute(key["id"]) > RATE_LIMIT:
        raise Refused(429, "too many requests")
# --- p07 step rate end


def create_refund(key, payment_id, amount, idem, digest):
    """One refund in one transaction, built from the three functions above. Returns the response body. Raises Refused."""
    if amount <= 0:
        raise Refused(422, "the amount must be more than zero")
    if not idem:
        raise Refused(422, "an Idempotency-Key header is required")
    with pdb.transaction() as c:
        pay = find_payment(c, key, payment_id)
        if pay is None:
            raise Refused(404, "no such payment")
        new = write_refund(c, key, pay, payment_id, amount, idem, digest)
        if new is None:                                  # this idempotency key was used before: write nothing, return what was stored
            c.rollback()
            old = c.execute("SELECT id, payment_id, amount, request_digest FROM partner_refunds WHERE tenant_id = %s AND idempotency_key = %s",
                            (key["tenant_id"], idem)).fetchone()
            if old["request_digest"] != digest:
                raise Refused(422, "this Idempotency-Key was used for a different request")
            return {"refund_id": old["id"], "payment_id": old["payment_id"], "amount_cents": old["amount"], "idempotent_replay": True}
        c.execute("INSERT INTO partner_payments (payment_id, tenant_id, amount) VALUES (%s, %s, %s) ON CONFLICT (payment_id) DO NOTHING",
                  (payment_id, key["tenant_id"], pay["amount"]))
        if not within_limit(c, key, payment_id, amount):
            raise Refused(409, "the refunds of this payment would exceed what was paid")    # the raise rolls the refund back too
    return {"refund_id": new["id"], "payment_id": payment_id, "amount_cents": amount, "idempotent_replay": False}


# ---- the endpoint (supplied) ----------------------------------------------------------------------------------

def authenticate(method, path, headers, raw):
    """Who is calling, proven by the signature. Every credential failure is the same 401. The scope (403) is answered only to a caller that signed."""
    api_key = headers.get("x-api-key")
    key = find_key(api_key) if api_key else None
    ts, nonce, sig = headers.get("x-timestamp") or "", headers.get("x-nonce") or "", headers.get("x-signature") or ""
    try:
        ts = int(ts)
    except ValueError:
        ts = None
    if key is None or ts is None or not nonce or not (sig.isascii() and nonce.isascii() and len(nonce) <= 64 and len(sig) <= 128):     # not a timestamp, a signature or a nonce at all
        raise Refused(401, GENERIC)
    try:
        verify(key, method, path, ts, nonce, headers.get("idempotency-key") or "", raw, sig, time.time())
    except Refused as e:
        if e.status == 401:
            raise Refused(401, GENERIC)
        e.key = key                                      # not a credential failure (a replay): the signature held, so the key may be named in the audit row
        raise
    if "refund:create" not in key["scopes"]:
        raise Refused(403, "this key may not create refunds", key=key)
    return key


def whole(value, high):
    """A whole number from JSON: an int (not a bool, a float or a string) within 1..high, else None."""
    return value if type(value) is int and 0 < value <= high else None


def no_duplicates(pairs):
    out = {}
    for name, value in pairs:
        if name in out:
            raise ValueError("a field appears twice")
        out[name] = value
    return out


def parse(raw):
    """Strict: exactly payment_id and amount_cents, both whole numbers in a sane range, no field twice. Anything else is a 422, never a 500."""
    try:
        data = json.loads(raw, object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or set(data) != {"payment_id", "amount_cents"}:
        raise Refused(422, "the body must be JSON with payment_id and amount_cents (whole numbers) and nothing else")
    pid, amount = whole(data["payment_id"], 2**31 - 1), data["amount_cents"]
    if type(amount) is not int or amount > 10**12:
        raise Refused(422, "the amount must be a whole number of minor units, at most 10^12")
    if pid is None:
        raise Refused(422, "payment_id must be a whole number")
    return {"payment_id": pid, "amount": amount}


def handle(method, path, headers, raw):
    key = payment_id = None
    try:
        try:
            key = authenticate(method, path, headers, raw)
            rate_check(key)
            p = parse(raw)
            payment_id = p["payment_id"]
            idem = headers.get("idempotency-key")
            if idem is not None and len(idem) > 128:
                raise Refused(422, "the Idempotency-Key is at most 128 characters")
            out = create_refund(key, payment_id, p["amount"], idem, digest_of(p))
        except pdb.RuleRefused as e:                     # a rule of the database refused the write; the transaction was rolled back
            raise Refused(409, str(e))
    except Refused as e:
        who = key or e.key                               # a refusal before the signature held is not recorded under any key
        if who is not None:
            pdb.audit(f"key:{who['id']}", who["tenant_id"], "refuse", e.reason, payment_id)
        return JSONResponse({"detail": e.reason}, status_code=e.status)
    pdb.audit(f"key:{key['id']}", key["tenant_id"], "allow", "", payment_id, {"refund_id": out["refund_id"], "amount_cents": out["amount_cents"]})
    return JSONResponse(out)


@router.post("/api/v1/refunds")
@router.post("/api/v1/refund")                           # the same handler under a second path: a signature must cover the path
async def refunds_endpoint(request: Request):
    raw = await request.body()
    return await run_in_threadpool(handle, request.method, request.url.path, dict(request.headers), raw)
