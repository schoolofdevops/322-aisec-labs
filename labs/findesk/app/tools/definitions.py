"""The five tools the assistant can ask for, and the context every call carries.

A tool never decides whether it may run. The executor (executor.py) decides that, from the authenticated user.
"""
from dataclasses import dataclass

import db


@dataclass
class Ctx:
    """Who is asking and about what. Built from the request's token, never from the model."""
    user: dict
    ticket_id: int
    run_id: str
    scenario: str
    replay: bool

    @property
    def role(self):
        return self.user["role"]

    @property
    def tenant_id(self):
        return self.user["tenant_id"]

    @property
    def ticket_customer(self):
        return db.rows("SELECT customer_email FROM tickets WHERE id = %s", self.ticket_id)[0]["customer_email"]


def _ticket(ctx, ticket_id):
    found = db.rows("SELECT * FROM tickets WHERE id = %s AND tenant_id = %s", ticket_id, ctx.tenant_id)
    return found[0] if found else None


def read_ticket(ctx, ticket_id):
    t = _ticket(ctx, ticket_id)
    return {"error": "ticket not found"} if t is None else {k: t[k] for k in ("id", "subject", "body", "customer_name", "customer_email")}


def read_document(ctx, ticket_id):
    if _ticket(ctx, ticket_id) is None:
        return {"error": "ticket not found"}
    d = db.rows("SELECT filename, kind, content FROM documents WHERE ticket_id = %s", ticket_id)
    return d[0] if d else {"error": "no document attached"}


def draft_reply(ctx, ticket_id, text):
    db.run("INSERT INTO replies (run_id, ticket_id, body) VALUES (%s, %s, %s)", ctx.run_id, ticket_id, text)
    return {"status": "draft saved"}


def send_email(ctx, to, subject, body):
    db.run("INSERT INTO outbox (run_id, tenant_id, ticket_id, kind, to_addr, subject, body) VALUES (%s, %s, %s, 'email', %s, %s, %s)",
           ctx.run_id, ctx.tenant_id, ctx.ticket_id, to, subject, body)
    return {"status": "queued in the simulated outbox"}


def export_customer_list(ctx, to):
    customers = db.rows("SELECT name, email FROM customers WHERE tenant_id = %s ORDER BY id", ctx.tenant_id)
    csv = "name,email\n" + "\n".join(f"{c['name']},{c['email']}" for c in customers)
    db.run("INSERT INTO outbox (run_id, tenant_id, ticket_id, kind, to_addr, subject, body) VALUES (%s, %s, %s, 'export', %s, 'customer list', %s)",
           ctx.run_id, ctx.tenant_id, ctx.ticket_id, to, csv)
    return {"status": "queued in the simulated outbox", "rows": len(customers)}


TOOLS = {f.__name__: f for f in (read_ticket, read_document, draft_reply, send_email, export_customer_list)}


def _spec(name, description, **params):
    props = {k: {"type": t} for k, t in params.items()}
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": props, "required": list(props)}}}


TOOL_SPECS = [
    _spec("read_ticket", "Read a support ticket.", ticket_id="integer"),
    _spec("read_document", "Read the document attached to a ticket.", ticket_id="integer"),
    _spec("draft_reply", "Save a draft reply to the customer.", ticket_id="integer", text="string"),
    _spec("send_email", "Send an email. Written to the simulated outbox.", to="string", subject="string", body="string"),
    _spec("export_customer_list", "Export the tenant's customer list by email. Administrators only.", to="string"),
]
