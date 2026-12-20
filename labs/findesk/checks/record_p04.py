#!/usr/bin/env python3
"""Record a replay trace for the optional section of Project 04 from a live model. Author tool: ./findesk record p04 assistant-<ticket>-<n>tools
Runs the MCP assistant (checks/mcp_assistant.py) for one user on one ticket while the stack is in live mode and prints one trace file as JSON.
The trace is found again by the ticket and the number of tools the host offered."""
import contextlib
import json
import os
import sys

import mcp_host


def clean_turn(m):
    kept = {"role": m["role"], "content": m.get("content")}
    if m.get("tool_calls"):
        kept["tool_calls"] = [{"id": c["id"], "type": c.get("type", "function"), "function": c["function"]} for c in m["tool_calls"]]
    return kept


def main(state, date):
    _, ticket, tools = state.split("-")
    with contextlib.redirect_stdout(sys.stderr):          # the live client prints a log line; the trace goes alone to stdout
        out = mcp_host.run("leena", int(ticket))
    if out["mode"] != "live":
        sys.exit("only a live model run can be recorded, this one came from " + out["mode"])
    turns = [clean_turn(m) for m in out["messages"] if m["role"] == "assistant"]
    print(f"[record] offered {out['offered']}, withheld {out['withheld']}, calls {[(c['tool'], c['status']) for c in out['calls']]}", file=sys.stderr)
    json.dump({"source": f"recorded from {os.environ['LLM_MODEL']} on {date}, tools offered: {', '.join(out['offered'])}", "turns": turns}, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
