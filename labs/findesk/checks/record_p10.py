#!/usr/bin/env python3
"""Record the replay trace for Project 10 from a live model. Author tool: ./findesk record p10 draft

Asks the Project 09 triage assistant for timeline entries about each prepared incident, through POST /ir/timeline as a responder,
while the stack is in live mode, and prints one trace file as JSON. A recorded run is keyed by the incident. Replay runs are never recorded.
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://localhost:8000"
INCIDENTS = ["INC-1", "INC-2"]


def require_live(mode):
    if mode != "live":
        raise ValueError("only a live model run can be recorded, this one came from " + mode)


def clean_turn(message):
    """The fields a replay needs, and nothing a provider added."""
    return {"role": message["role"], "content": message.get("content")}


def trace_file(model, date, runs):
    return {"source": f"recorded from {model} on {date}, state p10", "runs": runs}


def post(incident):
    req = urllib.request.Request(f"{BASE}/ir/timeline?incident={incident}", data=b"", method="POST", headers={"Authorization": "Bearer tok-daniel-soc"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)


def main(date):
    import db
    for incident in INCIDENTS:
        db.run("INSERT INTO ir_record (incident) VALUES (%s) ON CONFLICT DO NOTHING", incident)
    runs = {}
    for incident in INCIDENTS:
        post(incident)
        row = db.rows("SELECT * FROM ir_drafts WHERE incident = %s ORDER BY id DESC LIMIT 1", incident)[0]
        require_live(row["mode"])
        runs[incident] = {"turns": [clean_turn(t) for t in row["turns"]], "usage": row["usage"]}
        print(f"[record] {incident}: status {row['status']}, usage {row['usage']}", file=sys.stderr)
    json.dump(trace_file(os.environ["LLM_MODEL"], date, runs), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv[2] if len(sys.argv) > 2 else "unknown")
