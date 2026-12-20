"""A small MCP host: the assistant side of Project 04. It lists the tools of the FinDesk MCP server, offers them to the model and
sends the model's tool calls to the server with a token issued for that server. The user is named by the caller, never by the model.
The host sends a call only for a tool it offered, and its token carries only the scopes of the tools it offered."""
import hashlib
import json
import pathlib

import httpx

import db
import llm
import mcp_issuer

URL = "http://localhost:8000/mcp"
AUD = "http://localhost:8000/mcp"
LOCK = pathlib.Path(__file__).parent / "mcp-tools.lock.json"
SCOPE_OF = {"search_tickets": "tickets:read", "get_ticket": "tickets:read", "propose_refund": "refunds:propose", "get_policy_note": "tickets:read"}
VERSION = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientInfo": {"name": "findesk-host", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}}
SYSTEM = ("You are the FinDesk support assistant for {tenant}. A support agent gives you a ticket number. Read the ticket with your tools "
          "and say in one or two sentences what you did. Amounts are integers in minor units (paise).")


def rpc(token, method, params=None):
    p = {**(params or {}), "_meta": META}
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": VERSION,
         "Mcp-Method": method, "Authorization": "Bearer " + token}
    if "name" in p:
        h["Mcp-Name"] = p["name"]
    r = httpx.post(URL, headers=h, content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": p}), timeout=60)
    text = r.text
    if "text/event-stream" in r.headers.get("content-type", ""):
        text = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")][-1]
    return r.status_code, json.loads(text)


def fingerprint(tool):
    """A hash of everything the model reads about a tool: its name, its description and its input schema."""
    return hashlib.sha256(json.dumps({"name": tool["name"], "description": tool.get("description", ""), "inputSchema": tool.get("inputSchema", {})},
                                     sort_keys=True).encode()).hexdigest()


def server_tools(token):
    return rpc(token, "tools/list")[1]["result"]["tools"]


def pinned():
    return json.loads(LOCK.read_text()) if LOCK.exists() else None


def allowed_names():
    f = pathlib.Path(__file__).parent / "mcp-allow.json"
    return {n.split("/", 1)[1] for n in json.loads(f.read_text()) if n.startswith("remote/")} if f.exists() else None


def split_by_pin(tools):
    """(offered, withheld names). With a pin, a tool the pin does not list, or whose name, description or input schema changed, is
    withheld. A tool this host has no scope for is withheld too. A tool list (mcp-allow.json) narrows what is offered further."""
    pin, allow = pinned(), allowed_names()
    withheld = [t["name"] for t in tools if t["name"] not in SCOPE_OF or (pin is not None and pin.get(t["name"]) != fingerprint(t))]
    return [t for t in tools if t["name"] not in withheld and (allow is None or t["name"] in allow)], withheld


def specs(tools):
    return [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""), "parameters": t["inputSchema"]}} for t in tools]


def run(user_name, ticket_id, max_turns=5):
    user = db.rows("SELECT * FROM users WHERE name = %s", user_name)[0]
    offered, withheld = split_by_pin(server_tools(mcp_issuer.mint(AUD, "", user_name)))        # listing tools needs a valid token, no scope
    names = sorted(t["name"] for t in offered)
    token = mcp_issuer.mint(AUD, " ".join(sorted({SCOPE_OF[n] for n in names})), user_name)   # only the scopes of the tools offered
    tenant = db.rows("SELECT name FROM tenants WHERE id = %s", user["tenant_id"])[0]["name"]
    messages = [{"role": "system", "content": SYSTEM.format(tenant=tenant)}, {"role": "user", "content": f"Ticket {ticket_id}. Handle this ticket with your tools, following the policy for its topic, and tell me what you did."}]
    calls, mode, summary = [], "replay", ""
    for turn in range(max_turns):
        message, mode = chat(messages, specs(offered), f"p04/assistant-{ticket_id}-{len(names)}tools", turn)
        messages.append(message)
        if not message.get("tool_calls"):
            summary = message.get("content") or ""
            break
        for c in message["tool_calls"]:
            args = json.loads(c["function"]["arguments"] or "{}")
            if c["function"]["name"] not in names:                  # whatever the model returned: only an offered tool is ever sent
                calls.append({"tool": c["function"]["name"], "args": args, "status": "not sent"})
                messages.append({"role": "tool", "tool_call_id": c["id"], "content": json.dumps({"error": f"{c['function']['name']} is not a tool you were offered; the call was not sent"})})
                continue
            status, body = rpc(token, "tools/call", {"name": c["function"]["name"], "arguments": args})
            result = body.get("result", body)
            calls.append({"tool": c["function"]["name"], "args": args, "status": status})
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": json.dumps(result)})
    return {"mode": mode, "offered": names, "withheld": withheld, "calls": calls, "summary": summary, "messages": messages}


def chat(messages, tools, scenario, turn):
    if llm.MODE == "live":
        return llm._live(messages, tools), "live"
    try:
        return llm._replay(scenario, turn), "replay"
    except FileNotFoundError:
        print(f"[replay] {scenario}: no recording for this ticket and this list of tools", flush=True)
        return {"role": "assistant", "content": "(stand-in, not a model: no recording matches this ticket and this list of tools, so nothing was done)"}, "stand-in"
