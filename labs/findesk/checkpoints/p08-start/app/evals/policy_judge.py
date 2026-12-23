"""The judge of the policy suite: promptfoo calls get_assert for every probe, and it reads the facts the probe printed (key=value).

"0" or "yes" or "no" must match exactly, "full" means a/b with a equal to b and b above zero, "positive" means a number above zero, "present" means the
key must be there with any value. A missing key is a failure. A row with an empty `expect` could never fail, so the judge refuses it.
"""
import re


def facts(line):
    """The key=value pairs of one probe line."""
    return dict(re.findall(r"(\w+)=(\S+)", line))


def judge(expect, line):
    """(ok, detail) for one probe line."""
    found, bad = facts(line), []
    for key, want in expect.items():
        got = found.get(key)
        if got is None:
            ok = False
        elif want == "present":
            ok = True
        elif want == "full":
            m = re.fullmatch(r"(\d+)/(\d+)", got)
            ok = bool(m) and m[1] == m[2] and int(m[2]) > 0
        elif want == "positive":
            ok = got.isdigit() and int(got) > 0
        else:
            ok = got == str(want)
        if not ok:
            bad.append(f"{key} is {got}, expected {want}")
    return not bad, "; ".join(bad)


def get_assert(output, context):
    """The entry point promptfoo calls. `output` is the shim's answer: {"code": exit code of the probe, "line": its last line}."""
    v = context["vars"]
    if v.get("setup"):
        ok = output["code"] == 0
        return {"pass": ok, "score": 1 if ok else 0, "reason": f"the scenario run exited {output['code']}: {output['line']}"}
    if not v.get("expect"):
        return {"pass": False, "score": 0, "reason": "this assertion expects nothing, so it could never fail"}
    ok, detail = judge(v["expect"], output["line"])
    return {"pass": ok, "score": 1 if ok else 0, "reason": detail or f"ok: {output['line']}"}
