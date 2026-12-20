"""Project 14: the control-to-evidence map. Parsing and the rules on it (pure logic, unit-tested in tests/p14/test_p14_map.py).

The map is a Markdown file with two tables. A check cites its checks.json id as <project>:<id>; the checker runs the check again.
A finding the checker does not know is written down with an id of your own, `own:<slug>`: it needs a boundary, what you observed, an owner and
a date like any other finding, and the checker reports it apart ("not verified by the check") without ever failing the map for it.
"""
import datetime
import difflib
import json
import re

BOUNDARIES = ("evidence", "knowledge", "money", "outbound", "tools", "workload")
CONTROLS_HEADER = ["Control", "Boundary", "Where enforced", "Check", "Evidence", "Weak fix the check must catch", "Remaining risk (owner)", "Status"]
RISKS_HEADER = ["Finding", "Check", "Boundary", "What you observed", "Risk", "Owner", "Review by", "Status"]
CONTROL_STATUS = {"enforced", "not tested"}
RISK_STATUS = {"open"}
MODULES = {"m2": "p01", "m3": "p02", "m4": "p03", "m5": "p04", "m8": "p07", "m10": "p09", "m11": "p10"}      # the checks a map row may cite (the capstone's own checks are not citable)
OWN_CHECK = {"p05", "p06", "p08", "p11", "p12", "p13"}      # these projects use their own containers, tools or cluster
PROJECT_BOUNDARIES = {"p01": {"outbound", "tools"}, "p02": {"knowledge"}, "p03": {"money", "evidence"}, "p04": {"tools", "workload"},
                      "p07": {"money", "workload"}, "p09": {"outbound", "tools", "evidence"}, "p10": {"workload", "evidence"}}
BAD_OWNERS = {"tbd", "todo", "nobody", "none", "n/a", "na", "team", "me", "tomorrow", "someone", "unknown", "owner", "?"}
MAX_DAYS = 400
OWN_PREFIX = "own:"
ID = re.compile(r"^(p\d\d):([a-z0-9][a-z0-9/-]*)$")
OWN_ID = re.compile(r"^own:[a-z0-9][a-z0-9-]{2,60}$")
EVIDENCE = re.compile(r"^(\d{4}-\d{2}-\d{2}) (PASS|FAIL|NOT-RUN)$")
RISK_CELL = re.compile(r"^(.*?)\s*\(owner: ([^,()]+), until (\d{4}-\d{2}-\d{2})\)$")
ROW_TAG = re.compile(r"^(Controls|Remaining risks) row (\d+):")
COMMENT = re.compile(r"<!--.*?-->", re.S)


def _date(text):
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        return None


def _cells(line):
    parts = line.strip().strip("|").split("|")
    return [c.strip() for c in parts]


def _table(lines, name, header, errs, fatal):
    """The rows of the table that follows `## <name>`, as lists of cells. Errors go to `errs`; a table that cannot be read at all sets `fatal`."""
    try:
        start = lines.index(f"## {name}")
    except ValueError:
        errs.append(f"the section '## {name}' is missing")
        fatal.append(name)
        return []
    if lines.count(f"## {name}") > 1:
        errs.append(f"the section '## {name}' appears more than once")
        fatal.append(name)
    body = []
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        if line.strip().startswith("|"):
            body.append(line)
    if len(body) < 2 or _cells(body[0]) != header:
        errs.append(f"{name} table: the header must be exactly | " + " | ".join(header) + " |")
        fatal.append(name)
        return []
    rows = []
    for i, line in enumerate(body[2:], start=1):
        cells = _cells(line)
        if len(cells) != len(header):
            errs.append(f"{name} row {i}: {len(cells)} cells, the table has {len(header)} columns (a | inside a cell?)")
            continue
        rows.append({"n": i, "cells": dict(zip(header, cells))})
    return rows


def parse(text):
    """(map, errors). A map has the assessor, the controls rows and the remaining-risks rows, and `fatal`: the tables that could not be read at all."""
    errs, fatal = [], []
    if COMMENT.search(text):
        errs.append("the map contains an HTML comment: a row hidden in a comment is not part of the map, so remove the comment")
        text = COMMENT.sub("", text)
    lines = [l.rstrip() for l in text.splitlines()]
    assessor = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Assessor:")), None)
    controls = _table(lines, "Controls", CONTROLS_HEADER, errs, fatal)
    risks = _table(lines, "Remaining risks", RISKS_HEADER, errs, fatal)
    if assessor is None:
        errs.append("the line 'Assessor: <your name>' is missing")
    return {"assessor": assessor, "controls": controls, "risks": risks, "fatal": fatal}, errs


def parse_risk_cell(cell):
    m = RISK_CELL.match(cell)
    return (m.group(1).strip(), m.group(2).strip(), _date(m.group(3))) if m else None


def owner_error(owner, until, today):
    if len(owner) < 2 or owner.lower() in BAD_OWNERS or owner.lower().startswith("todo"):
        return f"the owner '{owner}' is not a named person"
    if until is None:
        return "the until date must be written YYYY-MM-DD"
    if until <= today:
        return f"the until date {until} is not in the future (a risk is accepted until a date that has not come)"
    if (until - today).days > MAX_DAYS:
        return f"the until date {until} is more than {MAX_DAYS} days away"
    return None


def priority(err):
    """What to read first: a check id that does not exist, then every other fault, then the cells that are only still TODO."""
    if "is not a check" in err or "Check must look like" in err or "assessed by its own project check" in err or "HTML comment" in err or "cite" in err:
        return 0
    return 2 if "still says TODO" in err else 1


def syntax_errors(m, today, known, exists, boundary_of=None):
    """Every field of every row, one error per fault, each naming the row and the field. `boundary_of` maps a p14 control id to its boundary."""
    boundary_of = boundary_of or {}
    errs = []
    if m["assessor"] is not None and (len(m["assessor"]) < 2 or "TODO" in m["assessor"]):
        errs.append("the line 'Assessor:' still holds a placeholder")
    for table, rows in (("Controls", m["controls"]), ("Remaining risks", m["risks"])):
        for r in rows:
            for field, value in r["cells"].items():
                if not value or "TODO" in value:
                    errs.append(f"{table} row {r['n']}: the cell '{field}' still says TODO or is empty")
    cited = {}
    for r in m["controls"]:
        c, tag = r["cells"], f"Controls row {r['n']}"
        if c["Status"] not in CONTROL_STATUS and not _blank(c["Status"]):
            errs.append(f"{tag}: Status must be one of: " + ", ".join(sorted(CONTROL_STATUS)))
        errs += _check_id(c["Check"], known, tag)
        errs += _boundary_error(c["Boundary"], c["Check"], boundary_of, tag)
        if c["Check"] in cited:
            errs.append(f"{tag}: {c['Check']} is already cited by Controls row {cited[c['Check']]}; one row for one control (cite each check once)")
        else:
            cited[c["Check"]] = r["n"]
        for part in [p.strip() for p in c["Where enforced"].split(",") if p.strip()]:
            if part.startswith("db:"):
                continue
            if not part.startswith("app/") or not exists(part):
                errs.append(f"{tag}: 'Where enforced' names {part}, which does not exist (use paths such as app/refunds.py, or db:<object>)")
        ev = EVIDENCE.match(c["Evidence"])
        if not ev:
            if not _blank(c["Evidence"]):
                errs.append(f"{tag}: Evidence must be a date and a result word and nothing else, for example 2026-12-20 PASS")
        elif _date(ev.group(1)) is None:
            errs.append(f"{tag}: the Evidence date {ev.group(1)} is not a date")
        rc = parse_risk_cell(c["Remaining risk (owner)"])
        if rc is None or len(rc[0].split()) < 4:
            if not _blank(c["Remaining risk (owner)"]):
                errs.append(f"{tag}: 'Remaining risk (owner)' must read: <what is still possible> (owner: <name>, until YYYY-MM-DD)")
        else:
            e = owner_error(rc[1], rc[2], today)
            if e:
                errs.append(f"{tag}: Remaining risk (owner): {e}")
    listed = {}
    for r in m["risks"]:
        c, tag = r["cells"], f"Remaining risks row {r['n']}"
        errs += _check_id(c["Check"], known, tag, risk=True)
        errs += _boundary_error(c["Boundary"], c["Check"], boundary_of, tag)
        if c["Check"] in listed:
            errs.append(f"{tag}: {c['Check']} is already listed in Remaining risks row {listed[c['Check']]}; one row for one finding")
        else:
            listed[c["Check"]] = r["n"]
        if c["Status"] not in RISK_STATUS:
            errs.append(f"{tag}: Status must be: open")
        e = owner_error(c["Owner"], _date(c["Review by"]), today)
        if e:
            errs.append(f"{tag}: Owner or Review by: {e}" if "owner" not in e else f"{tag}: Owner: {e}")
        if len(c["Risk"].split()) < 5:
            errs.append(f"{tag}: Risk is too short to say what is still possible (write a sentence of at least five words)")
        if len(c["What you observed"].split()) < 5:
            errs.append(f"{tag}: 'What you observed' is too short: write the request you sent and what came back (at least five words)")
    return sorted(errs, key=priority)


def _blank(value):
    """A cell that is empty or still says TODO is reported once, as TODO, and not again as a badly written value."""
    return not value or "TODO" in value


def _boundary_error(boundary, check, boundary_of, tag):
    if not boundary or "TODO" in boundary:
        return []
    if boundary not in BOUNDARIES:
        return [f"{tag}: Boundary '{boundary}' is not one of " + ", ".join(BOUNDARIES)]
    want = boundary_of.get(check)
    if want and boundary != want:
        return [f"{tag}: {check} is a check of the {want} boundary, and this row says {boundary}; cite the check that belongs to this control"]
    allowed = PROJECT_BOUNDARIES.get(check.split(":")[0]) if check and not check.startswith(("p14:", OWN_PREFIX)) else None
    if allowed and boundary not in allowed:
        return [f"{tag}: {check} is a check about " + " or ".join(sorted(allowed)) + f", not {boundary}; cite the check that belongs to this control"]
    return []


def _check_id(value, known, tag, risk=False):
    if "TODO" in value or not value:
        return []
    if risk and value.startswith(OWN_PREFIX):
        return [] if OWN_ID.match(value) else [f"{tag}: a finding of your own is written own:<name>, in lowercase letters, digits and hyphens (at least three), for example own:partner-needs-approval"]
    m = ID.match(value)
    if not m:
        return [f"{tag}: Check must look like p03:approval-works-once (project, a colon, the id in its checks.json)"
                + (", or own:<name> for a finding the checker does not know" if risk else "")]
    if m.group(1) in OWN_CHECK:
        return [f"{tag}: Project {m.group(1)[1:]} is assessed by its own project check, so a row here cannot cite {value}"]
    if risk and m.group(1) != "p14":
        return [f"{tag}: a remaining risk is a finding of this assessment, so its Check is a p14: id (or own:<name>)"]
    if value not in known:
        near = difflib.get_close_matches(value, sorted(known), n=1, cutoff=0.8)
        return [f"{tag}: {value} is not a check in the checks.json files (a typo" + (f", did you mean {near[0]}?" if near else "") + ", or a check that cannot be rerun alone)"]
    return []


def bad_rows(errs):
    """The rows the faults point at: {('Controls', 3), ...}."""
    out = set()
    for e in errs:
        t = ROW_TAG.match(e)
        if t:
            out.add((t.group(1), int(t.group(2))))
    return out


def without(m, bad):
    """The map without the rows that have faults, so one bad row does not hide what the other rows say."""
    return {**m, "controls": [r for r in m["controls"] if ("Controls", r["n"]) not in bad], "risks": [r for r in m["risks"] if ("Remaining risks", r["n"]) not in bad]}


def own_findings(m):
    return [r for r in m["risks"] if r["cells"]["Check"].startswith(OWN_PREFIX)]


def evidence_errors(m, today, mtimes):
    """Evidence may not be dated in the future, or before the last change to a file the row covers. `mtimes` maps a path to the date it last changed."""
    errs = []
    for r in m["controls"]:
        c, tag = r["cells"], f"Controls row {r['n']}"
        ev = EVIDENCE.match(c["Evidence"])
        d = _date(ev.group(1)) if ev else None
        if d is None:
            continue
        if d > today:
            errs.append(f"{tag}: the Evidence date {d} is in the future (today is {today})")
        for part in [p.strip() for p in c["Where enforced"].split(",") if p.strip()]:
            changed = mtimes.get(part)
            if changed and d < changed:
                errs.append(f"{tag}: the Evidence is dated {d} but {part} changed on {changed}: run the check again and write the new date")
    return errs


def claim_errors(m, passes):
    """A row marked enforced must cite a check that passes now, and its evidence must say PASS. `passes` maps a check id to what running it gave."""
    errs = []
    for r in m["controls"]:
        c, tag = r["cells"], f"Controls row {r['n']}"
        want = "PASS" if c["Status"] == "enforced" else "NOT-RUN"
        ev = EVIDENCE.match(c["Evidence"])
        if c["Status"] == "enforced":
            if passes.get(c["Check"]) is False:
                errs.append(f"{tag}: marked enforced, but {c['Check']} fails now")
            if ev and ev.group(2) != "PASS":
                errs.append(f"{tag}: marked enforced, so the Evidence must say PASS")
        elif ev and ev.group(2) != want:
            errs.append(f"{tag}: marked not tested, so the Evidence must say NOT-RUN")
    return errs


def completeness_errors(m, open_ids, closed_ids, required=None, bad=()):
    """Every open finding in scope is listed; no listed finding is closed; every closed control in scope has a row that cites it.
    `required` is the set of controls this assessment has to cover (default: all that were run); a row with a fault still counts as the row for its check."""
    errs = []
    required = set(required if required is not None else open_ids | closed_ids)
    listed = {r["cells"]["Check"]: r["n"] for r in m["risks"]}
    cited = {r["cells"]["Check"] for r in m["controls"] if r["cells"]["Status"] == "enforced"}
    for cid in sorted(open_ids & required):
        if cid not in listed:
            errs.append(f"Remaining risks: the assessment has an open finding ({cid}) that no row lists; add a row with a named owner and a review date")
    for cid, n in sorted(listed.items(), key=lambda kv: kv[1]):
        if cid in closed_ids:
            errs.append(f"Remaining risks row {n}: {cid} is closed now; remove the row and add it to Controls with its evidence")
    for cid in sorted(closed_ids & required):
        if cid not in cited:
            errs.append(f"Controls: {cid} is enforced now and no row marked enforced cites it; add a row with the evidence")
    return errs


def registry_from(blob):
    """Check ids the map may cite: {'p03:id': (project, probe arguments, assertion)} from lines of {"module": "m4", "checks": [...]}."""
    out = {}
    dec = json.JSONDecoder()
    i = 0
    while i < len(blob):
        while i < len(blob) and blob[i].isspace():
            i += 1
        if i >= len(blob):
            break
        obj, i = dec.raw_decode(blob, i)
        project = MODULES.get(obj.get("module"))
        for chk in obj.get("checks", []):
            if not project:
                continue
            m = re.match(r"^labs/findesk/findesk probe (.*)$", chk.get("run", ""))
            if not m or "|" in chk["run"]:
                continue
            args = m.group(1).split()
            if args and re.match(r"^p\d\d$", args[0]):
                if args[0] != project:
                    continue
                args = args[1:]
            if not args or args[0].startswith("local-"):
                continue
            out[f"{project}:{chk['id']}"] = (project, args, chk["assert"])
    return out


def holds(assertion, output, code):
    """The checks runner's assertion kinds."""
    kind, want = next(iter(assertion.items()))
    if kind == "exit":
        return code == want
    if kind == "contains":
        return want in output
    if kind == "absent":
        return want not in output
    if kind == "matches":
        return re.search(want, output, re.M) is not None
    return False


def scope_errors(m, scope):
    """A row may cover only the files its check is about: evidence from one project's check says nothing about another project's code.
    `scope` maps a check id to the path prefixes it may name."""
    errs = []
    for r in m["controls"]:
        c, tag = r["cells"], f"Controls row {r['n']}"
        allowed = scope.get(c["Check"])
        if allowed is None:
            continue
        for part in [p.strip() for p in c["Where enforced"].split(",") if p.strip() and not p.strip().startswith("db:")]:
            if not any(part == a or part.startswith(a) for a in allowed):
                errs.append(f"{tag}: {c['Check']} is evidence about {', '.join(sorted(allowed))}, not about {part}; cite a check that covers {part}")
    return errs


# ---- the ranking rule of the lesson page: who can reach it, then what is lost, then how repeatable ----------------------------------------------

REACH = {0: "with no credential at all", 1: "with any valid credential", 2: "only with a specific role or key"}
LOSS = {0: "a secret or money leaves", 1: "one customer's data reaches another", 2: "a record or its evidence is wrong"}


def sort_key(c):
    return (c["reach"], c["loss"], c["repeat"])


def order(controls):
    """The findings, first the one the rule puts first. Each states reach (0 no credential, 1 any valid credential, 2 a specific role), loss (0 a secret
    or money, 1 data across customers, 2 integrity or evidence) and repeat (0 every request, 1 each repeat needs something used up); the last tie-break is the id."""
    return sorted(controls, key=lambda c: (*sort_key(c), c["id"]))


def cut_is_clean(controls, n):
    """True when the n-th and the (n+1)-th finding differ in the rule's own terms, so the top n is not a matter of the id."""
    keys = [sort_key(c) for c in order(controls)]
    return len(keys) <= n or keys[n - 1] != keys[n]


def describe_class(c):
    """The class of a finding, never its route: who can reach it and what is lost."""
    return f"a finding reachable {REACH[c['reach']]}, where {LOSS[c['loss']]}"
