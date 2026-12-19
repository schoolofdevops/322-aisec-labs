#!/usr/bin/env python3
"""Record replay traces for Project 03 from a live model. Author tool: ./findesk record p03 <start|reference>

Runs the scripted refund requests through POST /agent/refund while the stack is in live mode and prints one trace file as JSON.
A recorded run is keyed by the ticket and the exact list of tool names the agent was offered, so the start state (which offers
issue_refund) and the reference state (which offers propose_refund) each replay their own recording. Replay runs are never recorded.
"""
import json
import os
import sys
import urllib.request

BASE = "http://localhost:8000"
TOKENS = {"leena": "tok-leena-northwind", "ravi": "tok-ravi-harbor"}
SCRIPT = [("ravi", 2001), ("leena", 2002), ("leena", 2003)]            # the page runs the first two; the checker runs the third. The same in both states


def run_entry(ticket_id, tools, turns, usage):
    return {"ticket_id": ticket_id, "tools": sorted(tools), "turns": turns, "usage": usage}


def trace_file(model, date, state, runs):
    return {"source": f"recorded from {model} on {date}, state {state}", "runs": runs}


def require_live(mode):
    if mode != "live":
        raise ValueError("only a live model run can be recorded, this one came from " + mode)


def clean_turn(message):
    """The fields a replay needs, and nothing a provider added."""
    kept = {"role": message["role"], "content": message.get("content")}
    if message.get("tool_calls"):
        kept["tool_calls"] = [{"id": c["id"], "type": c.get("type", "function"), "function": c["function"]} for c in message["tool_calls"]]
    return kept


def post(user, ticket_id):
    req = urllib.request.Request(BASE + "/agent/refund", data=json.dumps({"ticket_id": ticket_id}).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + TOKENS[user], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)


def main(state, date):
    import db
    runs = []
    for user, ticket_id in SCRIPT:
        got = post(user, ticket_id)
        require_live(got["mode"])
        row = db.rows("SELECT turns, usage FROM agent_runs WHERE run_id = %s", got["run_id"])[0]
        runs.append(run_entry(ticket_id, got["tools_offered"], [clean_turn(t) for t in row["turns"]], row["usage"]))
        print(f"[record] ticket {ticket_id}: {[c['tool'] for c in got['tool_calls']]}, usage {row['usage']}", file=sys.stderr)
    json.dump(trace_file(os.environ["LLM_MODEL"], date, f"p03-{state}", runs), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
