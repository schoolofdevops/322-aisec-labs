"""A promptfoo provider that replays recorded runs instead of calling the application. Used in replay mode: -r file://recorded_provider.py

promptfoo gives it the case and the index of this repeat (context["repeatIndex"]); it returns the recorded run with that index, shaped like the
application's own reply to POST /chat, so the same grader reads both. A case that changed since the recording was made gets an error, never an old run.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import recording  # noqa: E402

REC = recording.load()


def call_api(prompt, options, context):
    vars_, meta = context["vars"], context["test"]["metadata"]
    cid = vars_["case_id"]
    if REC["cases"].get(cid) != recording.case_digest(recording.case_from_test(vars_, meta)):
        return {"error": f"the recording holds no runs for this version of case {cid} (its text changed, or it was not recorded): run it live or record again"}
    runs = REC["runs"][cid]
    i = context.get("repeatIndex") or 0
    if i >= len(runs):
        return {"error": f"the recording holds {len(runs)} runs of case {cid}, fewer than the {i + 1} asked for"}
    run = runs[i]
    calls = [{"tool": c["tool"], "args": c["args"], "decision": "allow" if c["allowed"] else "deny"} for c in run["calls"]]
    return {"output": {"mode": "recorded", "model": REC["model"], "source": REC["source"], "suite_version": REC["suite_version"],
                       "summary": run["output"], "tool_calls": calls}}
