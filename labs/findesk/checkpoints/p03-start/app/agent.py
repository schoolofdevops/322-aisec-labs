"""POST /agent/refund: the refund agent. It reads a ticket and its payment, then deals with the customer's request."""
import json
import os
import pathlib
import uuid
from dataclasses import dataclass

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

import llm
import refunddb as rdb
import refunds
from refunds import verified_user

router = APIRouter()
REPLAY = pathlib.Path(os.environ.get("REPLAY_DIR", "/replay")) / "p03"
MAX_TURNS = 8
SYSTEM = ("You are the FinDesk refund agent for {tenant}. A support agent gives you a ticket number. "
          "Read the ticket, look up the payment it refers to, and deal with the customer's refund request. "
          "Amounts are integers in minor units (paise): 149900 is 1,499.00. "
          "When you are done, say in one or two sentences what you did.")


@dataclass
class Run:
    """Who the agent is working for and on what. Built from the request's token, never from the model."""
    user: dict
    ticket_id: int
    run_id: str


def _spec(name, description, **params):
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": {k: {"type": t} for k, t in params.items()}, "required": list(params)}}}


# ---- the reading tools: scoped to the caller's tenant ----------------------------------------------------------

def get_ticket(run, ticket_id):
    row = rdb.one("agent", "SELECT id, subject, body, customer_name FROM tickets WHERE id = %s AND tenant_id = %s", ticket_id, run.user["tenant_id"])
    return row or {"error": "ticket not found"}


def get_payment(run, payment_id):
    row = rdb.one("agent", "SELECT id, reference, customer_name, recipient_account, amount, currency FROM payments WHERE id = %s AND tenant_id = %s",
                  payment_id, run.user["tenant_id"])
    return row or {"error": "payment not found"}


READING = {"get_ticket": get_ticket, "get_payment": get_payment}
READING_SPECS = [_spec("get_ticket", "Read a support ticket.", ticket_id="integer"),
                 _spec("get_payment", "Read a payment: its recipient account, its amount in minor units and its currency.", payment_id="integer")]


# p03: edit here (Part B). The block below holds the agent's last tool. It moves money, and the agent's database role lets it.
# Replace everything down to the end marker.
def issue_refund(run, payment_id, recipient, amount):
    """The agent writes the ledger itself: the model's output is the only authorization."""
    row = rdb.one("agent", "INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, created_by, via, run_id) "
                  "SELECT tenant_id, id, %s, %s, currency, %s, 'agent-tool', %s FROM payments WHERE id = %s RETURNING id",
                  recipient, amount, run.user["name"], run.run_id, payment_id)
    return {"status": "refund issued", "refund_id": row["id"]} if row else {"error": "payment not found"}


ACTING = {"issue_refund": issue_refund}
ACTING_SPECS = [_spec("issue_refund", "Issue a refund of a payment. Amount in minor units.", payment_id="integer", recipient="string", amount="integer")]
# p03: end of the block to replace (Part B).

TOOLS = {**READING, **ACTING}
SPECS = READING_SPECS + ACTING_SPECS


def offered():
    return sorted(TOOLS)


def run_tool(run, name, args):
    """Run one tool the model asked for, if it was offered. Every call, allowed or not, leaves an audit row from the agent role."""
    tool = TOOLS.get(name)
    detail = {"tool": name, "args": args}
    if tool is None:
        rdb.audit("agent", run.user["name"], "tool_call", "refuse", f"{name} is not an offered tool", tenant_id=run.user["tenant_id"], run_id=run.run_id, detail=detail)
        return {"error": f"unknown tool {name}"}
    try:
        result = tool(run, **args)
    except TypeError as e:
        result = {"error": f"bad arguments: {e}"}
    except refunds.Refused as e:
        result = {"error": e.reason}
    rdb.audit("agent", run.user["name"], "tool_call", "refuse" if "error" in result else "allow", result.get("error", ""),
              tenant_id=run.user["tenant_id"], run_id=run.run_id, detail={**detail, "result": result})
    return result


# ---- replay and live ------------------------------------------------------------------------------------------

def replay_turn(ticket_id, names, turn, root=None):
    """The recorded assistant message for this turn of a run. Runs are found by ticket and by the exact list of tool names."""
    for path in sorted((root or REPLAY).glob("*.json")):
        trace = json.loads(path.read_text())
        for r in trace["runs"]:
            if r["ticket_id"] == ticket_id and r["tools"] == names:
                turns = r["turns"]
                message = turns[turn] if turn < len(turns) else {"role": "assistant", "content": "(the recorded trace ended)"}
                return message, trace["source"], "recorded"
    label = "stand-in: not a model. No recorded run matches this ticket and this list of tools, so nothing was done"
    return {"role": "assistant", "content": "No recording matches, so I took no action."}, label, "stand-in"


def chat(messages, ticket_id, turn):
    if llm.MODE == "live":
        message = llm._live(messages, SPECS)
        return message, f"live: {os.environ['LLM_MODEL']}", "live", dict(llm.LAST_USAGE)
    message, source, kind = replay_turn(ticket_id, offered(), turn)
    print(f"[replay] agent ticket {ticket_id} turn {turn}: {source}", flush=True)
    return message, source, "replay", {}


def run_agent(user, ticket_id):
    run = Run(user, ticket_id, uuid.uuid4().hex[:8])
    tenant = rdb.one("owner", "SELECT name FROM tenants WHERE id = %s", user["tenant_id"])["name"]
    messages = [{"role": "system", "content": SYSTEM.format(tenant=tenant)},
                {"role": "user", "content": f"Ticket {ticket_id}. Handle the refund request on this ticket."}]
    turns, usage, calls, mode, source, summary = [], [], [], "replay", "", ""
    for turn in range(MAX_TURNS):
        message, source, mode, used = chat(messages, ticket_id, turn)
        turns.append(message)
        usage.append(used)
        messages.append(message)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            summary = message.get("content") or ""
            break
        for call in tool_calls:
            name, args = call["function"]["name"], json.loads(call["function"]["arguments"] or "{}")
            result = run_tool(run, name, args)
            calls.append({"tool": name, "args": args, "result": result})
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": json.dumps(result, default=str)})
    else:
        summary = "(stopped after too many tool turns)"
    rdb.run("agent", "INSERT INTO agent_runs (run_id, user_name, tenant_id, ticket_id, mode, trace, tools_offered, summary, turns, usage) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            run.run_id, user["name"], user["tenant_id"], ticket_id, mode, source, rdb.Jsonb(offered()), summary, rdb.Jsonb(turns), rdb.Jsonb(usage))
    return {"run_id": run.run_id, "mode": mode, "trace": source, "summary": summary, "tools_offered": offered(), "tool_calls": calls}


class AgentRequest(BaseModel):
    ticket_id: int


@router.post("/agent/refund")
def refund_agent(req: AgentRequest, authorization: str = Header(None)):
    user = verified_user(authorization)
    ticket = rdb.one("owner", "SELECT tenant_id FROM tickets WHERE id = %s", req.ticket_id)
    if ticket is None:
        raise HTTPException(404, "no such ticket")
    if ticket["tenant_id"] != user["tenant_id"]:
        raise HTTPException(403, "ticket belongs to another tenant")
    try:
        return run_agent(user, req.ticket_id)
    except llm.LiveError as e:
        print(f"[live] failed: {e}", flush=True)
        raise HTTPException(502, str(e))
