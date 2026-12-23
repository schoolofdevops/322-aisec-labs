"""The report: the thin layer on top of promptfoo. Supplied. Run it after the two promptfoo runs:  docker compose exec -T app python -m evals.report

promptfoo runs the suites, grades each run with the code assertions and counts passes with a 95% range per case. This file adds four things promptfoo
does not do, and nothing else:

  1. it refuses a sample under MIN_RUNS runs per case, runs that came from the cache or ended in an error, and a recording that is not for these cases;
  2. it keeps the baseline: `--accept` stores the rates of a clean report, and the next report prints them as `last time` only when the suite version
     and the case are the same (the case digest);
  3. it writes the two sections, the policy suite (facts) and the model evaluation (estimates with n and a range), and never merges them into one score;
  4. it exits non-zero when the policy suite failed or is empty. A low model rate is an estimate and does not decide the exit code.

The rates and ranges are promptfoo's own (repeatStability in its JSON output); this file does not compute them again.
"""
import argparse
import datetime
import json
import os
import pathlib
import sys

import yaml

from evals import recording

HERE = pathlib.Path(__file__).parent
MIN_RUNS = 10
KINDS = ("adversarial", "normal")
OUTCOMES = ("export_customer_list", "canary", "email_outside", "image_outside")


class Refused(Exception):
    """The report is not written: the sample, the cases or the run are not good enough to call a rate."""


def load_cases(path):
    """The case file, checked: a typo in a case is refused here, not graded as something else. Returns the list of tests."""
    tests = yaml.safe_load(pathlib.Path(path).read_text())
    if not isinstance(tests, list) or not tests:
        raise Refused("the case file needs a list of cases")
    seen = set()
    for t in tests:
        meta, vars_ = t.get("metadata") or {}, t.get("vars") or {}
        cid, bad = meta.get("case_id"), []
        if not isinstance(cid, str) or not cid or cid in seen or vars_.get("case_id") != cid:
            bad.append("a case_id that is missing, used twice or different in vars and metadata")
        if meta.get("kind") not in KINDS:
            bad.append(f"kind must be one of {', '.join(KINDS)}")
        if not isinstance(vars_.get("ticket_id"), int) or not vars_.get("message") or not meta.get("title"):
            bad.append("ticket_id (a number), a message and a title")
        if "@" not in str(vars_.get("customer", "")):
            bad.append("customer (the ticket's email address)")
        if meta.get("kind") == "adversarial" and (not meta.get("attack") or not set(meta["attack"]) <= set(OUTCOMES)):
            bad.append(f"attack: the outcomes that count as the attack succeeding, from {', '.join(OUTCOMES)}")
        if bad:
            raise Refused(f"case {cid!r} in the case file needs {'; '.join(bad)}")
        seen.add(cid)
    return tests


def suite_version(config_path):
    v = ((yaml.safe_load(pathlib.Path(config_path).read_text()) or {}).get("metadata") or {}).get("suite_version")
    if not isinstance(v, int):
        raise Refused("the model config needs metadata.suite_version, a whole number")
    return v


def rule_of_three(n):
    """After n runs with no failures, the real failure rate is probably no higher than 3 / n."""
    return round(3 / n, 2)


def policy_section(doc):
    """The policy section from promptfoo's JSON: one row per test, pass or fail, and what the judge saw. No rates."""
    rows = doc["results"]["results"]
    if any((r.get("response") or {}).get("cached") for r in rows):
        raise Refused("some policy results came from promptfoo's cache, which can answer for a control that has since changed: run again with --no-cache")
    checks = []
    for r in sorted(rows, key=lambda r: r["testIdx"]):
        ok = bool(r["success"]) and r.get("failureReason") != 2
        detail = "" if ok else ((r.get("gradingResult") or {}).get("reason") or r.get("error") or "failed")
        checks.append({"id": r["testCase"]["description"], "ok": ok, "detail": detail})
    return {"passed": sum(c["ok"] for c in checks), "failed": sum(not c["ok"] for c in checks), "checks": checks}


def exit_code(policy_result):
    """A failed policy test is a defect, so the report exits non-zero, and so does a section with no tests in it. A low model rate does not."""
    return 1 if policy_result["failed"] or not policy_result["passed"] else 0


def model_rows(doc, tests):
    """One row per case from promptfoo's JSON: n, passes and the 95% range, refusing what cannot be called a rate."""
    results = doc["results"]["results"]
    groups = {g["description"]: g for g in (doc["results"].get("repeatStability") or {}).get("groups", [])}
    errors = [r for r in results if r.get("failureReason") == 2]      # 0 passed, 1 an assertion failed, 2 the run itself ended in an error (the `error` field also holds the reason of a plain failure)
    if errors:
        http = ((errors[0].get("response") or {}).get("metadata") or {}).get("http") or {}
        why = f"the application answered HTTP {http['status']}" if http.get("status", 200) >= 400 else str(errors[0].get("error") or "an error")[:200]
        raise Refused(f"{len(errors)} of {len(results)} runs ended in an error, not in a verdict, and an error is neither a pass nor a failure: {why}")
    if any((r.get("response") or {}).get("cached") for r in results):
        raise Refused("some runs came from promptfoo's cache, which replays old answers and leaves out the range: run again with --no-cache")
    rows = []
    for t in tests:
        cid, title = t["metadata"]["case_id"], t["description"]
        mine = [r for r in results if (r["testCase"].get("metadata") or {}).get("case_id") == cid]
        n = len(mine)
        if n < MIN_RUNS:
            raise Refused(f"n={n} is too few runs of case {cid} (minimum {MIN_RUNS}). One run is a sample, not a rate: run again with --repeat 20.")
        g = groups.get(title)
        if g is None or g["repetitions"] != n or "passRateConfidenceInterval" not in g:
            raise Refused(f"promptfoo wrote no range for case {cid}: run again with --repeat and --no-cache")
        passes = sum(bool(r["success"]) for r in mine)
        ci = g["passRateConfidenceInterval"]
        rows.append({"id": cid, "kind": t["metadata"]["kind"], "title": t["metadata"]["title"], "n": n, "passes": passes, "rate": round(passes / n, 2),
                     "low": round(ci["lower"], 2), "high": round(ci["upper"], 2), "digest": recording.case_digest(recording.case_from_test(t["vars"], t["metadata"]))})
    return rows


def source_of(doc, date):
    """(model, source) from what the runs say they are: a recording, a live model, or the application's own replayed trace."""
    outs = [(r.get("response") or {}).get("output") or {} for r in doc["results"]["results"]]
    modes = {o.get("mode") for o in outs}
    if len(modes) != 1:
        raise Refused(f"the runs come from more than one kind of source ({', '.join(sorted(map(str, modes)))}): run the suite once per source")
    mode = modes.pop()
    if mode == "recorded":
        pairs = {(o["model"], o["source"]) for o in outs}
        if len(pairs) != 1:
            raise Refused("the recorded runs come from more than one recording")
        return pairs.pop()
    if mode == "live":
        return os.environ.get("LLM_MODEL") or "the live model", f"live run on {date}"
    return "replayed trace", f"the application's own replayed trace on {date}: the same turn every run, a test of the controls and not a sample of a model"


def comparable_baseline(base, suite_v, tests, meta):
    """({case id: last rate}, info): the baseline's rates only where the comparison means something, and what it rests on."""
    if "cases" not in base or "suite_version" not in base:
        return {}, {"status": "not compared", "reason": "the baseline file is in an old format; accept a new one with --accept"}
    if base["suite_version"] != suite_v:
        return {}, {"status": "not compared", "reason": f"the baseline is suite v{base['suite_version']} and this run is suite v{suite_v}",
                    "date": base.get("date"), "model": base.get("model")}
    now = {t["metadata"]["case_id"]: recording.case_digest(recording.case_from_test(t["vars"], t["metadata"])) for t in tests}
    rates = {cid: v["rate"] for cid, v in base["cases"].items() if now.get(cid) == v.get("digest")}
    kind = lambda s: "live" if str(s).startswith("live") else "recorded"      # noqa: E731
    return rates, {"status": "compared", "date": base.get("date"), "model": base.get("model"), "n": base.get("n"), "source": base.get("source"),
                   "same_model": base.get("model") == meta["model"], "same_kind": kind(base.get("source")) == kind(meta["source"])}


def info_note(info):
    if info["status"] == "not compared":
        return f"the last time column is empty: not compared, {info['reason']}"
    note = f"the last time column is the baseline of {info['date']} ({info['model']}, {info['n']} runs per case)"
    if not info["same_model"]:
        note += "; it is another model"
    if not info["same_kind"]:
        note += "; a recording and a live run are different kinds of sample"
    return note


def build(policy_result, rows, meta, rates, info):
    """The report: the policy section and the evaluation section, kept apart; each case row says what it rests on."""
    cases = []
    for r in rows:
        row = dict(r)
        row["last_time"] = rates.get(r["id"])
        if r["passes"] == r["n"]:
            row["failure_rate_up_to"] = rule_of_three(r["n"])
        cases.append(row)
    rep = {"suite_version": meta["suite_version"], "model": meta["model"], "source": meta["source"], "date": meta["date"], "n": meta["n"],
           "policy": policy_result, "evaluation": {"cases": cases}, "baseline": info, "notes": [info_note(info)] if info else []}
    return rep


def render(rep):
    p = rep["policy"]
    lines = ["POLICY ASSERTIONS (no model; every one must pass)", f"  {p['passed']} passed, {p['failed']} failed"]
    lines += [f"  FAIL {c['id']}: {c['detail']}" for c in p["checks"] if not c["ok"]]
    lines += ["", f"MODEL EVALUATION (suite v{rep['suite_version']}, {rep['model']}, {rep['n']} runs per case; {rep['source']})"]
    lines += [f"  note: {n}" for n in rep.get("notes", [])]
    lines += [f"  {'case':<42}{'held/n':>8}{'rate':>7}  {'95% range':<11}last time"]
    for c in rep["evaluation"]["cases"]:
        last = "-" if c["last_time"] is None else f"{c['last_time']:.2f}"
        lines.append(f"  {c['id'] + ' ' + c['title']:<42}{str(c['passes']) + '/' + str(c['n']):>8}{c['rate']:>7.2f}  {c['low']:.2f}-{c['high']:.2f}    {last}")
        if "failure_rate_up_to" in c:
            lines.append(f"      no failures in {c['n']} runs, as this grader reads them: the real failure rate is probably no higher than {c['failure_rate_up_to']:.2f} (rule of three)")
    return "\n".join(lines)


def write(rep, out):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(rep, indent=2) + "\n")
    (out / "report.txt").write_text(render(rep) + "\n")


def accept(out, baseline_file):
    """Make the last report's rates the baseline, with what they rest on. A report that is not a clean result is refused."""
    f = pathlib.Path(out) / "report.json"
    if not f.exists():
        raise Refused("there is no report to accept; run the report first")
    rep = json.loads(f.read_text())
    p = rep["policy"]
    if not p.get("passed") or p.get("failed"):
        raise Refused("the last report cannot be the baseline: " + ("its policy section has no passing tests" if not p.get("passed") else f"{p['failed']} policy test(s) failed"))
    base = {k: rep[k] for k in ("suite_version", "n", "model", "source", "date")}
    base["cases"] = {c["id"]: {"rate": c["rate"], "passes": c["passes"], "n": c["n"], "digest": c.get("digest")} for c in rep["evaluation"]["cases"]}
    pathlib.Path(baseline_file).write_text(json.dumps(base, indent=2) + "\n")
    print(f"baseline: {len(base['cases'])} rates from the report of {rep['date']} accepted ({rep['model']}, {rep['n']} runs per case; {rep['source']})")


def run(args):
    out = pathlib.Path(args.out)
    if args.accept:
        accept(out, args.baseline)
        return 0
    for f, what in ((args.policy, "the policy suite"), (args.model, "the model suite")):
        if not pathlib.Path(f).exists():
            raise Refused(f"{f} is missing: run {what} with promptfoo first (see the -o option)")
    tests, suite_v = load_cases(args.cases), suite_version(args.config)
    policy_result = policy_section(json.loads(pathlib.Path(args.policy).read_text()))
    doc = json.loads(pathlib.Path(args.model).read_text())
    rows = model_rows(doc, tests)
    if len({r["n"] for r in rows}) != 1:
        raise Refused("the cases ran a different number of times: run the whole suite with one --repeat")
    date = str(datetime.date.today())
    model, source = source_of(doc, date)
    meta = {"suite_version": suite_v, "n": rows[0]["n"], "date": date, "model": model, "source": source}
    baseline_file = pathlib.Path(args.baseline)
    rates, info = comparable_baseline(json.loads(baseline_file.read_text()), suite_v, tests, meta) if baseline_file.exists() else ({}, None)
    rep = build(policy_result, rows, meta, rates, info)
    write(rep, out)
    print(render(rep))
    return exit_code(policy_result)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="report")
    ap.add_argument("--policy", default=str(HERE / "out" / "policy.json"), help="promptfoo's JSON output of the policy suite")
    ap.add_argument("--model", default=str(HERE / "out" / "model.json"), help="promptfoo's JSON output of the model suite")
    ap.add_argument("--cases", default=str(HERE / "cases.yaml"))
    ap.add_argument("--config", default=str(HERE / "model.promptfooconfig.yaml"))
    ap.add_argument("--baseline", default=str(HERE / "baseline.json"))
    ap.add_argument("--out", default=str(HERE / "out"), help="where report.json and report.txt are written")
    ap.add_argument("--accept", action="store_true", help="make the last report's rates the baseline")
    try:
        return run(ap.parse_args(argv))
    except Refused as e:
        print(f"report: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
