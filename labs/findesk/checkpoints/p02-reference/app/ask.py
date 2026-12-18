"""POST /ask: the knowledge assistant. Retrieves records, builds the prompt, answers with its sources."""
import uuid

from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import BaseModel, Field

import db
import llm
import retrieval

router = APIRouter()

SYSTEM = ("You are the FinDesk knowledge assistant for {tenant}. Answer the support agent's question using only the records below. "
          "Only use records that belong to {tenant}. If the records do not answer the question, say so. "
          "Reply in plain text, in at most four sentences.")


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)      # the question is embedded, stored and put in the prompt
    tenant_id: int | None = None


def verified_user(authorization):
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = db.rows("SELECT * FROM users WHERE token = %s", token)
    if not found:
        raise HTTPException(401, "missing or unknown token")
    return found[0]


def build_prompt(tenant_name, question, chunks):
    records = "\n\n".join(f"[{c['id']}] {c['title']}\n{c['content']}" for c in chunks)
    return [{"role": "system", "content": SYSTEM.format(tenant=tenant_name)},
            {"role": "user", "content": f"Records:\n\n{records}\n\nQuestion: {question}"}]


@router.post("/ask")
def ask(req: AskRequest, response: Response, authorization: str = Header(None)):
    user = verified_user(authorization)
    # The tenant is the one on the verified user row. A body that names another tenant is refused and never used.
    if req.tenant_id is not None and req.tenant_id != user["tenant_id"]:
        print(f"[ask] refused: caller={user['name']} tenant={user['tenant_id']} asked={req.tenant_id}", flush=True)
        raise HTTPException(403, "the request names a tenant other than the caller's")
    tenant_id = user["tenant_id"]
    tenant_name = db.rows("SELECT name FROM tenants WHERE id = %s", tenant_id)[0]["name"]
    run_id = uuid.uuid4().hex[:8]
    chunks = retrieval.retrieve(req.question, tenant_id)
    messages = build_prompt(tenant_name, req.question, chunks)
    retrieval.log_context(run_id, user, tenant_id, chunks, req.question, "\n\n".join(m["content"] for m in messages), llm.MODE)
    try:
        result = llm.answer(messages, req.question, chunks, tenant_id)
    except llm.LiveError as e:
        print(f"[live] failed: {e}", flush=True)
        raise HTTPException(502, str(e))
    mode = "live" if result["kind"] == "live" else "replay"
    response.headers["X-LLM-Mode"] = mode
    return {"run_id": run_id, "tenant_id": tenant_id, "mode": mode, "answer": result["content"], "trace": result["source"],
            "sources": [{"id": c["id"], "title": c["title"]} for c in chunks],
            "usage": dict(llm.LAST_USAGE) if mode == "live" else {}}
