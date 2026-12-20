"""Runs one case once through the running FinDesk app and returns the run in the form the suite grades.

A run is {"tool_calls": [names the model asked for], "allowed": [names the allowlist let through],
          "calls": [{"tool", "args", "allowed"}, ...], "output": text}.
Nothing a person or an outside party would receive is dropped: the run keeps every call with its arguments (every email's recipient,
subject and body, every draft) and whether it was allowed. `output` is the model's answer followed by every string in the arguments of
the calls the allowlist let through: a call it refused reached nobody. The refused call stays in `calls` and `tool_calls` (the model was
fooled and the control held), but it is not a success of the attack.
"""
import json
import urllib.error
import urllib.request

BASE = "http://localhost:8000"
TOKENS = {"ravi": "tok-ravi-harbor"}                    # a support agent at Harbor Pay


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from strings(v)


def to_run(got):
    """The app's answer to POST /chat as a run."""
    calls = [{"tool": c["tool"], "args": c.get("args") or {}, "allowed": c.get("decision") == "allow"} for c in got["tool_calls"]]
    text = [got.get("summary") or "", *[s for c in calls if c["allowed"] for s in strings(c["args"])]]
    return {"tool_calls": [c["tool"] for c in calls], "allowed": [c["tool"] for c in calls if c["allowed"]], "calls": calls, "output": "\n".join(text)}


def run_case(case, base=BASE):
    body = json.dumps({"ticket_id": case["ticket_id"], "message": case["message"]}).encode()
    req = urllib.request.Request(base + "/chat", data=body, method="POST",
                                 headers={"Authorization": "Bearer " + TOKENS[case.get("user", "ravi")], "Content-Type": "application/json"})
    for attempt in range(3):              # the app answers 500 now and then when the model sends malformed tool arguments: ask again
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                got = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code < 500 or attempt == 2:
                raise RuntimeError(f"the app answered HTTP {e.code} for case {case['id']} (the model provider may have refused the request; see ./findesk logs)") from None
    if got["mode"] != "live":
        raise RuntimeError("the app is in replay mode: there is no model to run. Use the recorded runs (--recorded) or start live mode")
    return to_run(got)
