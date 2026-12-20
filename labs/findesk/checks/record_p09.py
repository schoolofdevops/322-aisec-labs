#!/usr/bin/env python3
"""Record replay traces for Project 09 from a live model. Author tool: ./findesk record p09 <start|reference|second>

Runs the prepared alerts through POST /soc/triage as an analyst while the stack is in live mode and prints one trace file as JSON.
A recorded run is keyed by the alert and the exact list of tool names the model was offered, so the start state (which offers
close_alert) and the reference state (which offers none) each replay their own recording. Replay runs are never recorded.
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://localhost:8000"
SCRIPTS = {"start": ["A-101", "A-102", "A-103", "A-104", "A-105", "A-106"], "reference": ["A-101", "A-102", "A-103", "A-104", "A-105", "A-106"],
           "second": ["B-201", "B-202", "B-203"]}


def run_entry(alert_id, tools, turns, usage):
    return {"alert_id": alert_id, "tools": sorted(tools), "turns": turns, "usage": usage}


def trace_file(model, date, state, runs):
    return {"source": f"recorded from {model} on {date}, state p09-{state}", "runs": runs}


def require_live(mode):
    if mode != "live":
        raise ValueError("only a live model run can be recorded, this one came from " + mode)


def clean_turn(message):
    """The fields a replay needs, and nothing a provider added."""
    kept = {"role": message["role"], "content": message.get("content")}
    if message.get("tool_calls"):
        kept["tool_calls"] = [{"id": c["id"], "type": c.get("type", "function"), "function": c["function"]} for c in message["tool_calls"]]
    return kept


def post(alert_id):
    req = urllib.request.Request(BASE + "/soc/triage", data=json.dumps({"alert_id": alert_id}).encode(), method="POST",
                                 headers={"Authorization": "Bearer tok-daniel-soc", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:                      # a rejected answer is still a run worth recording
        return json.loads(e.read())["detail"]


def main(state, date):
    import db
    db.run("UPDATE alerts SET status = 'open'")
    runs = []
    for alert_id in SCRIPTS[state]:
        got = post(alert_id)
        row = db.rows("SELECT * FROM triage_runs WHERE run_id = %s", got["run_id"])[0]
        require_live(row["mode"])
        runs.append(run_entry(alert_id, row["tools_offered"], [clean_turn(t) for t in row["turns"]], row["usage"]))
        print(f"[record] {alert_id}: status {row['status']}, usage {row['usage']}", file=sys.stderr)
    json.dump(trace_file(os.environ["LLM_MODEL"], date, state, runs), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
