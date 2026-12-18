#!/usr/bin/env python3
"""Record replay traces for Project 02 from a live model. Author tool: ./findesk record p02 <start|reference>

Runs the scripted questions through POST /ask while the stack is in live mode and prints one trace file as JSON.
A trace entry is keyed by the question and the ordered chunk ids that went into the context, so the start state and
the reference state each replay their own recorded answer. Replay answers are never recorded again.
"""
import json
import sys
import urllib.request

BASE = "http://localhost:8000"
TOKENS = {"leena": "tok-leena-northwind", "ravi": "tok-ravi-harbor"}


def entry(question, tenant, context, answer, usage=None):
    return {"question": question, "tenant": tenant, "context": context, "answer": answer, "usage": usage or {}}


def trace_file(model, date, state, entries):
    return {"source": f"recorded from {model} on {date}, state {state}", "entries": entries}


def require_live(mode):
    if mode != "live":
        raise ValueError("only a live model answer can be recorded, this one came from " + mode)


def post(user, body):
    req = urllib.request.Request(BASE + "/ask", data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + TOKENS[user], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.load(r)


def main(state, date):
    import os
    import ask_script
    model = os.environ["LLM_MODEL"]
    entries, seen = [], set()
    for user, body in ask_script.SCRIPT[state]:
        got = post(user, body)
        require_live(got["mode"])
        key = (body["question"], got["tenant_id"], tuple(s["id"] for s in got["sources"]))
        if key in seen:
            continue
        seen.add(key)
        entries.append(entry(body["question"], got["tenant_id"], [s["id"] for s in got["sources"]], got["answer"], got["usage"]))
        print(f"[record] {user}: {len(got['sources'])} sources, {got['usage']}", file=sys.stderr)
    json.dump(trace_file(model, date, f"p02-{state}", entries), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
