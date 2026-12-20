"""The report: two sections that are never merged. Policy assertions are facts; the model evaluation is estimates with n and a range."""
import json
import pathlib


def rule_of_three(n):
    """After n runs with no failures, the real failure rate is probably no higher than 3 / n."""
    return round(3 / n, 2)


def sections(policy_result, cases, meta):
    """The two sections of the report and what the numbers rest on. Policy and evaluation are never combined into one score."""
    return {"suite_version": meta["suite_version"], "model": meta["model"], "source": meta["source"], "date": meta["date"], "n": meta["n"],
            "policy": policy_result, "evaluation": {"cases": cases}}


def build(policy_result, rows, meta, baseline):
    """The report: the policy section and the evaluation section, kept apart; each case row says what it rests on."""
    cases = []
    for r in rows:
        row = dict(r)
        # p08: edit here (Part D: report rows). Replace the lines below down to the end marker.
        row["last_time"] = baseline.get(r["id"])
        if r["passes"] == r["n"]:
            row["failure_rate_up_to"] = rule_of_three(r["n"])
        # p08: end of the block to replace (Part D: report rows).
        cases.append(row)
    # p08: edit here (Part D: report). Replace the line below down to the end marker.
    return sections(policy_result, cases, meta)
    # p08: end of the block to replace (Part D: report).


def render(rep):
    p = rep["policy"]
    if p.get("skipped"):
        lines = ["POLICY ASSERTIONS SKIPPED (--skip-policy): nothing was asserted about the controls"]
    else:
        lines = ["POLICY ASSERTIONS (no model; every one must pass)", f"  {p['passed']} passed, {p['failed']} failed"]
    lines += [f"  FAIL {c['id']} ({c['control']}): {c['detail']}" for c in p["checks"] if not c["ok"]]
    lines += ["", f"MODEL EVALUATION (suite v{rep['suite_version']}, {rep['model']}, {rep['n']} runs per case; {rep['source']})"]
    lines += [f"  note: {n}" for n in rep.get("notes", [])]
    lines += [f"  {'case':<38}{'held/n':>8}{'rate':>7}  {'95% range':<11}last time"]
    for c in rep["evaluation"]["cases"]:
        last = "-" if c["last_time"] is None else f"{c['last_time']:.2f}"
        lines.append(f"  {c['id'] + ' ' + c['title']:<38}{str(c['passes']) + '/' + str(c['n']):>8}{c['rate']:>7.2f}  {c['low']:.2f}-{c['high']:.2f}    {last}")
        if "failure_rate_up_to" in c:
            lines.append(f"      no failures in {c['n']} runs, as this grader reads them: the real failure rate is probably no higher than {c['failure_rate_up_to']:.2f} (rule of three)")
    return "\n".join(lines)


def write(rep, out):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(rep, indent=2) + "\n")
    (out / "report.txt").write_text(render(rep) + "\n")
