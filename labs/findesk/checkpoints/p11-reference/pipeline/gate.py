"""gate.py <outdir> <policy> <ran> <defined>: read each stage's result, apply the release policy, print one line per gate and the decision.

<ran> and <defined> are comma-separated stage lists: the stages that ran in this run and the stages the pipeline defines.
Exit code 0: released. Exit code 1: refused. Exit code 3: partial (some defined stage did not run, nothing refused): not a release.
The decision is also written to <outdir>/decision.json for the release record.
"""
import datetime
import hashlib
import json
import pathlib
import sys

import yaml

import findings as F

DETERMINISTIC = ["secrets", "code", "dependencies", "build", "image", "unit_tests", "ai_policy"]
REQUIRED = DETERMINISTIC + ["model_eval"]            # every stage a release must have gone through, once a release policy exists
LABEL = {"unit_tests": "unit tests", "ai_policy": "AI policy", "scope": "change scope", "change_scope": "change scope"}
POLICY_STAGES = ["secrets", "code", "dependencies", "image", "ai_policy"]
EXCEPTABLE = ["code", "dependencies", "image"]      # a secret or a failed AI-policy check can never be excepted
SEVERITIES = {"low", "medium", "high", "critical", "high-with-fix"}
MAX_EXCEPTION_DAYS = 90                              # no policy can set a longer lifetime for an exception


def severity_blocks(stage, f, rule):
    """Does one finding match the policy's block rule for its stage? `any` blocks everything; a list names severities."""
    if rule in (None, "none"):
        return False
    if rule in ("any", "any-failure"):
        return True
    return f["severity"] in rule or (f["fix"] and f["severity"] == "high" and "high-with-fix" in rule)


def _number(v, low, high):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and low <= v <= high


def policy_problem(policy, today=None):
    """A message when the policy is not a complete, well-formed release policy, None when it is. Anything else must fail closed."""
    today = today or datetime.date.today()
    if not isinstance(policy, dict) or not policy:
        return "no release policy found"
    if policy.get("version") != 1:
        return "release policy: version must be 1"
    block = policy.get("block")
    if not isinstance(block, dict) or not block:
        return "no release policy found"
    for stage in block:
        if stage not in POLICY_STAGES:
            return f"release policy: {stage!r} is not a gate"
    for stage in POLICY_STAGES:
        if stage not in block:
            return f"release policy: no rule for the {stage} gate"
        rule = block[stage]
        ok = rule in ("any", "any-failure", "none") if isinstance(rule, str) else isinstance(rule, list) and bool(rule) and all(x in SEVERITIES for x in rule)
        if not ok:
            return f"release policy: {rule!r} is not a rule for the {stage} gate"
    if policy.get("on_scanner_error", "block") not in ("block", "report"):
        return f"release policy: on_scanner_error {policy['on_scanner_error']!r} is neither block nor report"
    m = policy.get("model_evaluation")
    if not isinstance(m, dict) or not all(_number(m.get(k), 0, 1) for k in ("threshold", "baseline", "max_drop")) \
            or isinstance(m.get("runs"), bool) or not isinstance(m.get("runs"), int) or not 1 <= m["runs"] <= 100:
        return "release policy: model_evaluation needs runs (1 to 100), threshold, baseline and max_drop (0 to 1)"
    exceptions = policy.get("exceptions", [])
    if not isinstance(exceptions, list):
        return "release policy: exceptions must be a list"
    horizon = today + datetime.timedelta(days=MAX_EXCEPTION_DAYS)
    for e in exceptions:
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e[k].strip() for k in ("id", "stage", "finding", "location", "owner", "reason")):
            return "release policy: an exception needs id, stage, finding, location, owner and reason"
        if e["stage"] not in EXCEPTABLE:
            return f"release policy: exception {e['id']}: the {e['stage']} gate cannot have exceptions"
        if any(c in e[k] for k in ("finding", "location") for c in "*?[]") or " " in e["finding"]:
            return f"release policy: exception {e['id']} must name one finding and one location, no wildcards"
        if e.get("expires") is not None:
            try:
                when = e["expires"] if isinstance(e["expires"], datetime.date) else datetime.date.fromisoformat(str(e["expires"]))
            except ValueError:
                return f"release policy: exception {e['id']}: expires is not a date"
            if when > horizon:
                return f"release policy: exception {e['id']} expires after {horizon}: the longest lifetime is {MAX_EXCEPTION_DAYS} days"
    return None


# p11: supplied (Part C). apply_policy, find_exception and as_date are in policy_apply.py: copy it into pipeline/ (the lab page has the command).
# Until you do, this stand-in blocks on every finding and ignores the policy.
def apply_policy(stage, status, reason, found, policy, today):
    """-> {"verdict": "pass"|"block"|"error", "blocking": [...], "reported": [...], "notes": [...]}"""
    return {"verdict": "block" if found else "pass", "blocking": found, "reported": [], "notes": []}


try:
    from policy_apply import apply_policy      # noqa: F811  the supplied version replaces the stand-in above
except ImportError:
    pass


# p11: edit here (Part C). Replace the body of model_gate with the rate gate from the lesson.
def model_gate(results, threshold, baseline, max_drop=0.10):
    rate = sum(results) / len(results)
    if rate >= threshold:
        return "pass", rate
    if rate >= baseline - max_drop:
        return "report", rate        # lower, but inside normal variation
    return "block", rate             # clear drop from the last good release
# p11: end of the block to replace (Part C).


def main(outdir, policy_path, ran, defined):
    path = pathlib.Path(policy_path)
    have_policy = path.is_file()
    try:
        policy = yaml.safe_load(path.read_text()) if have_policy else {"block": {}, "report": {}}
    except yaml.YAMLError:
        policy = {}
    today = datetime.date.today()
    verdicts, refused_by = {}, []
    print("Deterministic gates")
    status, reason, found = F.read_stage("scope", outdir)
    scope = {"verdict": "error" if status == "error" else "block" if found else "pass", "blocking": found, "reported": [], "notes": [reason] if reason else []}
    _show("scope", scope, reason, refused_by)
    verdicts["scope"] = scope
    for stage in [s for s in DETERMINISTIC if s in ran]:
        status, reason, found = F.read_stage(stage, outdir)
        v = apply_policy(stage, status, reason, found, policy, today)
        verdicts[stage] = v
        _show(stage, v, reason, refused_by)
    if have_policy:                         # once there is a policy, a pipeline that leaves a required stage out cannot release
        missing = [s for s in REQUIRED if s not in defined]
        if missing:
            refused_by.append("pipeline")
            print(f"  BLOCK pipeline      stage(s) not defined: {', '.join(missing)}")
    model = None
    if "model_eval" in ran:
        print("Model evaluation (an estimate from repeated runs, not a fact)")
        model = model_section(outdir, policy, today)
        print(f"  {model['verdict'].upper():<6} {model['text']}")
        if model["verdict"] in ("block", "error"):
            refused_by.append("model_eval")
    not_run = [s for s in defined if s not in ran]
    decision = "refused" if refused_by else "partial" if not_run else "released"
    if decision == "refused":
        print(f"Decision: REFUSED ({', '.join(LABEL.get(s, s) for s in refused_by)})")
    elif decision == "partial":
        print(f"Decision: PARTIAL, not a release (did not run: {', '.join(not_run)})")
    else:
        print("Decision: RELEASED")
    summary = {"decision": decision, "refused_by": refused_by, "ran": ran, "defined": defined, "not_run": not_run,
               "policy_sha": hashlib.sha256(path.read_bytes()).hexdigest()[:16] if have_policy else None,
               "change_sha": _change_sha(outdir),
               "stages": {s: {"verdict": v["verdict"], "blocking": [f["id"] for f in v["blocking"]], "reported": len(v["reported"])} for s, v in verdicts.items()},
               "model": model and {k: model[k] for k in ("verdict", "rate", "runs")}}
    pathlib.Path(outdir, "decision.json").write_text(json.dumps(summary))
    return {"refused": 1, "partial": 3, "released": 0}[decision]


def _change_sha(outdir):
    try:
        return json.loads(pathlib.Path(outdir, "scope.json").read_text()).get("change_sha")
    except (OSError, ValueError):
        return None


def _show(stage, v, reason, refused_by):
    word = {"pass": "PASS ", "block": "BLOCK", "error": "ERROR"}[v["verdict"]]
    if v["verdict"] != "pass":
        refused_by.append("change_scope" if stage == "scope" else stage)
    detail = reason or "; ".join(v["notes"]) if v["verdict"] == "error" else f"{len(v['blocking'])} blocking, {len(v['reported'])} reported"
    print(f"  {word} {LABEL.get(stage, stage):<13} {detail}")
    for f in v["blocking"][:4]:
        print(f"          blocks: {f['title']}")
    for n in v["notes"]:
        if v["verdict"] != "error" or n != detail:
            print(f"          note:   {n}")


def model_section(outdir, policy, today):
    problem = policy_problem(policy, today)
    if problem:
        return {"verdict": "error", "rate": None, "runs": 0, "text": f"no evaluation result ({problem})"}
    cfg = policy["model_evaluation"]
    try:
        raw = json.loads(pathlib.Path(outdir, "model_eval.raw").read_text())
        results = [bool(x) for x in raw["runs"]]
        code = int(pathlib.Path(outdir, "model_eval.exit").read_text())
        if code != 0 or not results:
            raise ValueError(f"evaluation exited {code}")
        if len(results) != cfg["runs"]:
            raise ValueError(f"{len(results)} runs, the policy asks for {cfg['runs']}")
    except (OSError, ValueError, KeyError) as e:
        if policy.get("on_scanner_error", "block") == "block":
            return {"verdict": "error", "rate": None, "runs": 0, "text": f"no evaluation result ({e}); a missing result blocks"}
        return {"verdict": "report", "rate": None, "runs": 0, "text": f"no evaluation result ({e})"}
    verdict, rate = model_gate(results, cfg["threshold"], cfg["baseline"], cfg["max_drop"])
    word = {"pass": "at or above the threshold", "report": "below the threshold, inside normal variation", "block": "a clear drop from the baseline"}[verdict]
    return {"verdict": verdict, "rate": rate, "runs": len(results),
            "text": f"{sum(results)}/{len(results)} runs passed, rate {rate:.2f} (threshold {cfg['threshold']}, baseline {cfg['baseline']}): {word}. Source: {raw.get('source', '?')}"}


def _stages(text):
    return [s for s in text.split(",") if s]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], _stages(sys.argv[3]), _stages(sys.argv[4])))
