"""FinDesk model gateway. The one place that holds the provider key.

A service calls POST /v1/complete with its own credential. The gateway identifies the service, refuses a call that asks for more than one
call may, asks gateway_policy.decide for a decision, forwards an allowed call to the provider with the provider key, counts what the
provider reports as used, and writes one model_usage row for every call it saw.
"""
import os

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictInt, StrictStr

import creds
import db
import gateway_policy
import gateway_store as store

app = FastAPI(title="FinDesk model gateway")
UPSTREAM = "http://provider:9000/v1/complete"
PROVIDER_KEY = os.environ.get("P13_GATEWAY_KEY", "")
MAX_CALL_TOKENS = 10_000        # the most one call may ask for, so a single call can never be a large share of a day's ceiling
DECISIONS = {200: "allowed", 403: "refused: model not allowed", 413: "refused: call too large", 429: "refused: ceiling reached"}


class Call(BaseModel):
    model: StrictStr = Field(min_length=1, max_length=64)
    tokens: StrictInt = Field(gt=0, le=1_000_000)       # the most the call may use; the provider reports what it used


def upstream(call):
    return httpx.post(UPSTREAM, json={"model": call.model, "tokens": call.tokens}, headers={"Authorization": "Bearer " + PROVIDER_KEY}, timeout=30)


def reported_tokens(r, reserved):
    """What the provider says the call used. A body without a usable number is counted at the reservation."""
    try:
        n = r.json()["usage"]["total_tokens"]
    except (ValueError, KeyError, TypeError):
        return reserved
    return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else reserved


def log_call(service, call, decision, status, tokens=None):
    db.run("INSERT INTO model_usage (service, model, tokens, decision, status) VALUES (%s, %s, %s, %s, %s)",
           service, call.model, call.tokens if tokens is None else tokens, decision, status)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/v1/complete")
def complete(call: Call, authorization: str = Header(None)):
    token = (authorization or "").removeprefix("Bearer ").strip()
    service = creds.lookup(token)
    if service is None:
        log_call("(no credential)", call, "refused: credential", 401)
        raise HTTPException(401, "missing, unknown or revoked service credential")
    status = 413 if call.tokens > MAX_CALL_TOKENS else gateway_policy.decide(service, call.model, call.tokens)
    if status != 200:
        log_call(service, call, DECISIONS.get(status, "refused"), status)
        raise HTTPException(status, DECISIONS.get(status, "refused"))
    # decide has counted the call's size as a reservation; from here every way out settles it
    try:
        r = upstream(call)
    except httpx.HTTPError:
        store.release(service, call.tokens)
        log_call(service, call, "error: provider unreachable", 502)
        raise HTTPException(502, "provider unreachable")
    if r.status_code != 200:
        store.release(service, call.tokens)
        log_call(service, call, f"provider answered {r.status_code}", 502)
        raise HTTPException(502, "the provider refused the call")      # the provider's own error text stays in the gateway
    used = reported_tokens(r, call.tokens)
    store.settle(service, call.tokens, used)
    log_call(service, call, DECISIONS[200], 200, used)
    return JSONResponse(r.json(), 200)
