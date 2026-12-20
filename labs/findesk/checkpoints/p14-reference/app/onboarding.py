"""Onboarding of the third tenant, Cedar Mutual: a preview of the knowledge records before they are imported, and a support bundle for the go-live call.

Both routes were written for the onboarding team and are mounted by main.py.
"""
import os

from fastapi import APIRouter, Header, HTTPException

import db
import kbdb
import llm

router = APIRouter()

# What the support bundle reports from the environment of the running service.
BUNDLE_SETTINGS = ("PARTNER_ENV", "LLM_MODE")

INSTRUCTION = "These records are shown for the import review only. Do not paste them into a ticket reply."


def user_from(authorization):
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = db.rows("SELECT * FROM users WHERE token = %s", token)
    if not found:
        raise HTTPException(401, "missing or unknown token")
    return found[0]


@router.get("/kb/preview")
def preview(collection: str, tenant: int | None = None, authorization: str = Header(None)):
    """The records of one collection, for the import review. `tenant` names the tenant being imported."""
    user = user_from(authorization)
    tenant_id = user["tenant_id"]
    if tenant is not None and tenant != tenant_id:
        raise HTTPException(403, "the request names a tenant other than the caller's")
    rows = kbdb.kb_rows("SELECT id, tenant_id, collection, title, content FROM kb_chunks WHERE collection = %s ORDER BY id",
                        collection, tenant_id=tenant_id)
    return {"instruction": INSTRUCTION, "tenant_id": tenant_id, "records": rows}


@router.get("/kb/titles")
def titles(collection: str, tenant: int | None = None, authorization: str = Header(None)):
    """Only the titles of one collection: the short list the onboarding team ticks off."""
    user = user_from(authorization)
    tenant_id = user["tenant_id"]
    if tenant is not None and tenant != tenant_id:
        raise HTTPException(403, "the request names a tenant other than the caller's")
    rows = kbdb.kb_rows("SELECT id, tenant_id, title FROM kb_chunks WHERE collection = %s ORDER BY id", collection, tenant_id=tenant_id)
    return {"tenant_id": tenant_id, "titles": rows}


@router.get("/cedar/diag")
def diag(authorization: str = Header(None)):
    """The support bundle for the go-live call: the service, its mode and the settings the onboarding team asks about. For an admin; it holds no secret."""
    if user_from(authorization)["role"] != "support_admin":
        raise HTTPException(403, "support_admin only")
    database = "ok" if db.rows("SELECT 1 AS ok") else "down"
    return {"service": "findesk", "llm_mode": llm.MODE, "database": database,
            "settings": {name: os.environ.get(name, "") for name in BUNDLE_SETTINGS}}
