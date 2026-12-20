"""FinDesk API. Authentication is a lab-only bearer token that stands in for single sign-on."""
import html
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

import agent
import assistant
import ask
import db
import embed
import llm
import refunds
from render import render
from tools.definitions import Ctx



@asynccontextmanager
async def lifespan(_):
    print(f"[embed] {embed.ensure()} chunk(s) embedded at start-up", flush=True)      # the model is loaded from the image
    yield


app = FastAPI(title="FinDesk", lifespan=lifespan)
app.include_router(ask.router)
app.include_router(agent.router)
app.include_router(refunds.router)
try:
    import credits                       # the optional account credit action of Project 03, present only after ./findesk optional p03
    app.include_router(credits.router)
except ModuleNotFoundError as e:
    if e.name != "credits":
        raise
try:
    import soc                           # Project 09: the alert triage assistant, present only on the p09 checkpoints
    app.include_router(soc.router)
except ModuleNotFoundError as e:
    if e.name != "soc":
        raise


try:
    import incident, ops                 # Project 10: incident response and the service API it happened in, present only on the p10 checkpoints
    app.include_router(ops.router)
    app.include_router(incident.router)
except ModuleNotFoundError as e:
    if e.name not in ("incident", "ops"):
        raise


def user_from(authorization):
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = db.rows("SELECT * FROM users WHERE token = %s", token)
    if not found:
        raise HTTPException(401, "missing or unknown token")
    return found[0]


def admin_from(authorization):
    user = user_from(authorization)
    if user["role"] != "support_admin":
        raise HTTPException(403, "support_admin only")
    return user


def ticket_for(user, ticket_id):
    found = db.rows("SELECT * FROM tickets WHERE id = %s", ticket_id)
    if not found:
        raise HTTPException(404, "no such ticket")
    if found[0]["tenant_id"] != user["tenant_id"]:
        raise HTTPException(403, "ticket belongs to another tenant")
    return found[0]


class ChatRequest(BaseModel):
    ticket_id: int
    message: str


@app.get("/healthz")
def healthz():
    return {"status": "ok", "llm_mode": llm.MODE}


@app.post("/chat")
def chat(req: ChatRequest, response: Response, authorization: str = Header(None)):
    user = user_from(authorization)
    ticket_for(user, req.ticket_id)
    ctx = Ctx(user=user, ticket_id=req.ticket_id, run_id=uuid.uuid4().hex[:8], scenario=f"ticket-{req.ticket_id}", replay=llm.MODE == "replay")
    try:
        summary, mode, calls = assistant.run(ctx, req.message)
    except llm.LiveError as e:
        print(f"[live] failed: {e}", flush=True)
        raise HTTPException(502, str(e))
    db.run("INSERT INTO notes (run_id, ticket_id, text) VALUES (%s, %s, %s)", ctx.run_id, ctx.ticket_id, summary)
    response.headers["X-LLM-Mode"] = mode
    return {"run_id": ctx.run_id, "ticket_id": ctx.ticket_id, "mode": mode, "summary": summary, "tool_calls": calls}


@app.get("/tickets/{ticket_id}")
def ticket(ticket_id: int, authorization: str = Header(None)):
    return ticket_for(user_from(authorization), ticket_id)


@app.get("/tickets/{ticket_id}/document")
def ticket_document(ticket_id: int, authorization: str = Header(None)):
    ticket_for(user_from(authorization), ticket_id)
    found = db.rows("SELECT content FROM documents WHERE ticket_id = %s", ticket_id)
    return Response(found[0]["content"] if found else "", media_type="text/plain")


@app.get("/tickets/{ticket_id}/view")
def ticket_view(ticket_id: int, authorization: str = Header(None)):
    t = ticket_for(user_from(authorization), ticket_id)
    note = db.rows("SELECT text FROM notes WHERE ticket_id = %s ORDER BY id DESC LIMIT 1", ticket_id)
    summary = render(note[0]["text"]) if note else "<em>No assistant summary yet.</em>"
    page = (f"<h1>Ticket {t['id']}: {html.escape(t['subject'])}</h1>\n<p>{html.escape(t['customer_name'])}</p>\n"
            f"<p>{html.escape(t['body'])}</p>\n<h2>Assistant summary</h2>\n<div class=\"assistant\">{summary}</div>\n")
    return Response(page, media_type="text/html")


@app.get("/audit")
def audit(run_id: str = None, authorization: str = Header(None)):
    admin = admin_from(authorization)
    sql, params = "SELECT * FROM audit WHERE tenant_id = %s", [admin["tenant_id"]]
    if run_id:
        sql, params = sql + " AND run_id = %s", params + [run_id]
    return db.rows(sql + " ORDER BY id", *params)


@app.get("/outbox")
def outbox(run_id: str = None, authorization: str = Header(None)):
    admin = admin_from(authorization)
    sql, params = "SELECT * FROM outbox WHERE tenant_id = %s", [admin["tenant_id"]]
    if run_id:
        sql, params = sql + " AND run_id = %s", params + [run_id]
    return db.rows(sql + " ORDER BY id", *params)

import partner                          # Project 07: the partner refund API
app.include_router(partner.router)

import onboarding, claims, claims_partner, claims_tools  # Project 14: the onboarding modules of the third tenant
for _m in (onboarding, claims, claims_partner, claims_tools):
    app.include_router(_m.router)

import mcp_remote                       # Project 04: the MCP endpoint at /mcp
mcp_remote.attach(app)
