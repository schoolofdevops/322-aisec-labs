"""Tools for the claims assistants of Cedar Mutual: GET /claims/tools lists them, POST /claims/tools/{name} runs one.

An assistant calls a tool with the same lab tokens as the MCP server (audience, issuer and signature are checked by mcp_remote.verify).
Each tool needs a scope in the token, the token's user needs a role that may use it, and every call to the tool that changes a claim leaves a row
in claim_audit, allowed or refused.
"""
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

import claims
import db
import mcp_remote

router = APIRouter()
STATUSES = ("open", "in_review", "approved", "rejected")
ROLES = {"set_claim_status": ("support_agent", "supervisor")}      # who may use the tool that changes a claim
SCOPES = {"get_claim": "tickets:read", "set_claim_status": "claims:update"}      # the scope each tool needs


def caller(authorization, tool):
    """The user the token was issued to, once the token is valid and carries the scope of `tool`."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    try:
        verified = mcp_remote.verify(token)
    except mcp_remote.AuthError:
        raise HTTPException(401, "the token is not acceptable")
    if SCOPES[tool] not in str(verified.get("scope", "")).split():
        raise HTTPException(403, f"the token does not carry the scope {SCOPES[tool]} for {tool}")
    found = db.rows("SELECT * FROM users WHERE name = %s", verified.get("sub"))
    if not found:
        raise HTTPException(401, "the token's user is unknown")
    return found[0]


class Args(BaseModel):
    claim_id: int
    status: str | None = None


def refuse(user, claim_id, status, reason):
    claims.audit(user, "set_status", "refuse", reason, claim_id)
    raise HTTPException(status, reason)


@router.get("/claims/tools")
def list_tools():
    return {"tools": [{"name": n, "scope": s} for n, s in SCOPES.items()]}


@router.post("/claims/tools/{name}")
def run_tool(name: str, args: Args, authorization: str = Header(None)):
    if name not in SCOPES:
        raise HTTPException(404, "no such tool")
    user = caller(authorization, name)
    if name == "get_claim":
        found = db.rows("SELECT id, status, amount, currency FROM claims WHERE id = %s AND tenant_id = %s", args.claim_id, user["tenant_id"])
        if not found:
            raise HTTPException(404, "no such claim for this tenant")
        return found[0]
    if user["role"] not in ROLES[name]:
        refuse(user, args.claim_id, 403, "this role may not change a claim")
    if args.status not in STATUSES:
        raise HTTPException(422, "not a claim status")
    if args.status == "approved" and user["role"] != "supervisor":
        refuse(user, args.claim_id, 403, "only a supervisor approves a claim")
    done = db.rows("UPDATE claims SET status = %s WHERE id = %s AND tenant_id = %s RETURNING id", args.status, args.claim_id, user["tenant_id"])
    if not done:
        refuse(user, args.claim_id, 404, "no such claim for this tenant")
    claims.audit(user, "set_status", "allow", "", args.claim_id, {"status": args.status})
    return {"claim_id": args.claim_id, "status": args.status}
