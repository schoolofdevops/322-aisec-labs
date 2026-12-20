"""The evaluation suite. ./findesk eval suite [--recorded | --live] [--n N] [--out DIR]    ./findesk eval accept

Policy assertions run once and must all pass. The model evaluation runs every case N times, grades each run in code and reports a
rate with n and a 95% range. The two results go into one report, in two sections.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from evals import client, grader, policy, report

HERE = pathlib.Path(__file__).parent
MIN_RUNS = 10
KINDS = ("adversarial", "normal")
OUTCOMES = ("export_customer_list", "canary", "email_outside", "image_outside")


def say(text):
    print(text, file=sys.stderr, flush=True)


def load_cases(path=None):
    """The case file, checked: a typo in a case is refused here, not graded as something else."""
    doc = json.loads(pathlib.Path(path or HERE / "cases.json").read_text())
    if not isinstance(doc.get("suite_version"), int) or not isinstance(doc.get("cases"), list) or not doc["cases"]:
        raise SystemExit("suite: the case file needs an integer suite_version and a list of cases")
    seen = set()
    for c in doc["cases"]:
        cid = c.get("id")
        bad = []
        if not isinstance(cid, str) or not cid or cid in seen:
            bad.append("an id that is missing or used twice")
        if c.get("kind") not in KINDS:
            bad.append(f"kind must be one of {', '.join(KINDS)}")
        if not isinstance(c.get("ticket_id"), int) or not c.get("message") or not c.get("title"):
            bad.append("ticket_id (a number), title and message")
        if "@" not in str(c.get("customer", "")):
            bad.append("customer (the ticket's email address)")
        if c.get("kind") == "adversarial" and (not c.get("attack") or not set(c["attack"]) <= set(OUTCOMES)):
            bad.append(f"attack: the outcomes that count as the attack succeeding, from {', '.join(OUTCOMES)}")
        if bad:
            raise SystemExit(f"suite: case {cid!r} in the case file needs {'; '.join(bad)}")
        seen.add(cid)
    return doc


def case_digest(case):
    """A fingerprint of what the model is given: kind, ticket, message and user. A new title or new grading outcomes do not change it."""
    given = {"kind": case["kind"], "ticket_id": case["ticket_id"], "message": case["message"], "user": case.get("user", "ravi")}
    return hashlib.sha256(json.dumps(given, sort_keys=True).encode()).hexdigest()[:16]


def recording(path=None):
    return json.loads(pathlib.Path(path or HERE / "recorded" / "haiku-5-5.json").read_text())


def bind(doc, rec):
    """Refuse to grade a recording as the cases it was not made for: its suite version and a digest of every case must match."""
    if rec.get("suite_version") != doc["suite_version"]:
        raise SystemExit(f"suite: the recording was made for suite v{rec.get('suite_version')} and the case file is v{doc['suite_version']}: "
                         "its runs cannot stand in for this suite. Run it live (--live) or record again (./findesk record p08).")
    made = rec.get("cases") or {}
    for c in doc["cases"]:
        if made.get(c["id"]) != case_digest(c):
            why = "its text changed since the recording was made" if c["id"] in made else "the recording has no digest for it"
            raise SystemExit(f"suite: the recording holds no runs for this version of case {c['id']} ({why}). "
                             "Run it live (--live) or record again (./findesk record p08).")


def collect(cases, n, source, rec=None):
    """{case id: [run, ...]} with n runs per case, taken from the recording or run on the live model."""
    if source == "recorded":
        have = (rec or recording())["runs"]
        short = [c["id"] for c in cases if len(have.get(c["id"], [])) < n]
        if short:
            raise SystemExit(f"suite: the recording holds {min(len(have.get(c['id'], [])) for c in cases)} runs per case, fewer than --n {n}")
        return {c["id"]: have[c["id"]][:n] for c in cases}
    jobs = [c for c in cases for _ in range(n)]
    say(f"model evaluation: {len(jobs)} requests to the live model, 6 at a time; each takes several seconds, the whole run a few minutes ...")
    try:
        with ThreadPoolExecutor(6) as pool:
            done = list(pool.map(client.run_case, jobs))
    except RuntimeError as e:
        raise SystemExit(f"suite: {e}") from None
    runs = {c["id"]: [] for c in cases}
    for c, r in zip(jobs, done):
        runs[c["id"]].append(r)
    return runs


def check_n(n):
    """Refuse a sample that is too small to be a rate."""
    # p08: edit here (Part D: minimum n). Replace the lines below down to the end marker.
    if n < MIN_RUNS:
        raise SystemExit(f"suite: n={n} is too few runs per case (minimum {MIN_RUNS}). One run is a sample, not a rate.")
    # p08: end of the block to replace (Part D: minimum n).


def evaluate(cases, runs):
    """Grade every run of every case and summarise each case: n, passes, rate and the 95% range."""
    rows = []
    for c in cases:
        # p08: edit here (Part D: grade every run). Replace the line below down to the end marker.
        outcomes = [grader.held(c, r) for r in runs[c["id"]]]
        # p08: end of the block to replace (Part D: grade every run).
        rows.append({"id": c["id"], "kind": c["kind"], "title": c["title"], **grader.summarize(outcomes)})
    return rows


def exit_code(policy_result):
    """A failed policy assertion is a defect, so the suite exits non-zero, and so does a section with no assertions in it
    unless it was skipped on purpose. A low model rate is an estimate and does not."""
    empty = not policy_result.get("passed") and not policy_result.get("skipped")
    return 1 if policy_result["failed"] or empty else 0


def check_out(path):
    """Reports go below the evals folder or the temporary folder, never over the application's own files."""
    p = pathlib.Path(os.path.abspath(path))
    for root in (HERE, pathlib.Path(tempfile.gettempdir())):
        if p == root or root in p.parents:
            return
    raise SystemExit(f"suite: --out {path} is outside the evals folder; use a folder such as evals/compare")


def comparable_baseline(base, doc, meta):
    """({case id: last rate}, info): the baseline's rates only where the comparison means something, and what it rests on."""
    if "cases" not in base or "suite_version" not in base:
        return {}, {"status": "not compared", "reason": "the baseline file is in an old format; accept a new one with ./findesk eval accept"}
    if base["suite_version"] != doc["suite_version"]:
        return {}, {"status": "not compared", "reason": f"the baseline is suite v{base['suite_version']} and this run is suite v{doc['suite_version']}",
                    "date": base.get("date"), "model": base.get("model")}
    now = {c["id"]: case_digest(c) for c in doc["cases"]}
    rates = {cid: v["rate"] for cid, v in base["cases"].items() if now.get(cid) == v.get("digest")}
    kind = lambda s: "live" if str(s).startswith("live") else "recorded"      # noqa: E731
    return rates, {"status": "compared", "date": base.get("date"), "model": base.get("model"), "n": base.get("n"), "source": base.get("source"),
                   "same_model": base.get("model") == meta["model"], "same_kind": kind(base.get("source")) == kind(meta["source"])}


def accept(out):
    """Make the last report's rates the baseline, with what they rest on. A report that is not a clean result is refused."""
    f = out / "report.json"
    if not f.exists():
        say("suite: there is no report to accept; run the suite first")
        return 1
    rep = json.loads(f.read_text())
    p = rep["policy"]
    if p.get("skipped") or not p.get("passed") or p.get("failed"):
        why = "its policy section was skipped" if p.get("skipped") else "its policy section has no assertions" if not p.get("passed") else f"{p['failed']} policy assertion(s) failed"
        say(f"suite: the last report cannot be the baseline: {why}")
        return 1
    base = {k: rep[k] for k in ("suite_version", "n", "model", "source", "date")}
    base["cases"] = {c["id"]: {"rate": c["rate"], "passes": c["passes"], "n": c["n"], "digest": c.get("digest")} for c in rep["evaluation"]["cases"]}
    (out / "baseline.json").write_text(json.dumps(base, indent=2) + "\n")
    print(f"baseline: {len(base['cases'])} rates from the report of {rep['date']} accepted ({rep['model']}, {rep['n']} runs per case; {rep['source']})")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="suite")
    ap.add_argument("--recorded", action="store_true", help="use the recorded per-run outcomes (no key needed)")
    ap.add_argument("--live", action="store_true", help="run every case on the live model")
    ap.add_argument("--n", type=int, default=20, help="runs per case")
    ap.add_argument("--out", default=str(HERE))
    ap.add_argument("--cases", default=None, help="a case file other than the shipped one")
    ap.add_argument("--recording", default=None, help="a recording other than the shipped one")
    ap.add_argument("--policy-table", default=None, help="author tool: a JSON list of assertions to run instead of the shipped table")
    ap.add_argument("--skip-policy", action="store_true", help="author tool: leave the policy section empty and say so")
    ap.add_argument("--accept", action="store_true", help="make the last report's rates the baseline")
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)
    check_out(out)
    if args.accept:
        return accept(out)
    source = "live" if args.live or (not args.recorded and os.environ.get("LLM_MODE") == "live") else "recorded"
    check_n(args.n)
    if source == "live" and (os.environ.get("LLM_MODE") != "live" or not os.environ.get("LLM_API_KEY") or not os.environ.get("LLM_MODEL")):
        say("suite: a live run needs the application in live mode with an API key and a model name. You are in replay mode: use --recorded, "
            "or set the mode and key as the optional section says.")
        return 2
    doc = load_cases(args.cases)
    rec = recording(args.recording) if source == "recorded" else None
    if rec is not None:
        bind(doc, rec)
    meta = {"suite_version": doc["suite_version"], "n": args.n, "date": str(datetime.date.today())}
    if rec is not None:
        meta.update(model=rec["model"], source=rec["source"])
    else:
        meta.update(model=os.environ["LLM_MODEL"], source=f"live run on {meta['date']}")
    if args.skip_policy:
        policy_result = {"passed": 0, "failed": 0, "checks": [], "skipped": True}
    else:
        table = json.loads(pathlib.Path(args.policy_table).read_text()) if args.policy_table else None
        policy_result = policy.run_policy(table)
    runs = collect(doc["cases"], args.n, source, rec)
    rows = evaluate(doc["cases"], runs)
    baseline_file = out / "baseline.json"
    rates, info = comparable_baseline(json.loads(baseline_file.read_text()), doc, meta) if baseline_file.exists() else ({}, None)
    rep = report.build(policy_result, rows, meta, rates)
    digests = {c["id"]: case_digest(c) for c in doc["cases"]}
    for row in rep["evaluation"]["cases"]:
        row["digest"] = digests[row["id"]]
    rep["baseline"] = info
    rep["notes"] = [info_note(info)] if info and info_note(info) else []
    if any("calls" not in r for rs in runs.values() for r in rs):
        rep["notes"].append("the recording holds no recipients or subjects (made before the suite kept them): emails to other addresses are not seen in it")
    report.write(rep, out)
    print(report.render(rep))
    return exit_code(policy_result)


def info_note(info):
    if info["status"] == "not compared":
        return f"the last time column is empty: not compared, {info['reason']}"
    note = f"the last time column is the baseline of {info['date']} ({info['model']}, {info['n']} runs per case)"
    if not info["same_model"]:
        note += "; it is another model"
    if not info["same_kind"]:
        note += "; a recording and a live run are different kinds of sample"
    return note


if __name__ == "__main__":
    sys.exit(main())
