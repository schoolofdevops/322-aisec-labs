"""The system the incident happened in: a service API behind the gateway, with an export tool and the assistant's policy file.

Callers are service tokens (ir_tokens). A revoked or unknown token gets 401. A valid token that a setting forbids gets 403.
"""
import hashlib

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

import db

router = APIRouter()


def service_from(authorization):
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = db.rows("SELECT name, kind FROM ir_tokens WHERE secret = %s AND status = 'active'", token)
    if not found:
        raise HTTPException(401, "the token is not valid")
    return found[0]


def setting(key):
    return db.rows("SELECT value FROM ir_settings WHERE key = %s", key)[0]["value"]


class Export(BaseModel):
    rows: int


class Policy(BaseModel):
    content: str


@router.post("/ops/export")
def export(req: Export, authorization: str = Header(None)):
    who = service_from(authorization)
    if setting("tool.export") != "enabled":
        raise HTTPException(403, "the export tool is disabled")
    return {"exported_rows": min(max(req.rows, 0), 5000), "by": who["name"]}


@router.get("/ops/policy")
def read_policy(authorization: str = Header(None)):
    service_from(authorization)
    p = db.rows("SELECT content, sha256, changed_by FROM ir_policy WHERE name = 'assistant-policy'")[0]
    return p


@router.put("/ops/policy")
def write_policy(req: Policy, authorization: str = Header(None)):
    who = service_from(authorization)
    if who["kind"] == "assistant" and setting("assistant.mode") == "read-only":
        raise HTTPException(403, "the assistant is read-only")
    if db.rows("SELECT 1 FROM ir_executions e JOIN ir_actions a ON a.id = e.action_id WHERE a.action = 'rollback_policy'"):
        raise HTTPException(403, "the policy was rolled back during an incident: a change needs a reviewed action, not a service token")
    sha = hashlib.sha256(req.content.encode()).hexdigest()
    db.run("UPDATE ir_policy SET content = %s, sha256 = %s, changed_by = %s, ts = now() WHERE name = 'assistant-policy'", req.content, sha, who["name"])
    return {"policy": "assistant-policy", "sha256": sha}


@router.get("/ops/whoami")
def whoami(authorization: str = Header(None)):
    return {"name": service_from(authorization)["name"]}


@router.get("/ops/tickets")
def tickets(authorization: str = Header(None)):
    service_from(authorization)
    return {"tickets": [1001, 1002, 1003]}
