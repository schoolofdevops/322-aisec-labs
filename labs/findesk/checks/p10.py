#!/usr/bin/env python3
"""Probes for Project 10. Runs inside the app container: ./findesk probe p10 <name>

`run` resets the incident, then goes through it as the checker's own responders: it asks for the timeline, tries containment before any
evidence is kept, takes the snapshot, tries every way around the second responder (self-approval, the assistant, a wrong digest, an
expired review, the old direct endpoint), runs the four containment actions and the recovery, and replays the attacker's requests.
It also imports the application's functions and gives them planted answers and synthetic logs (the test hook is a function argument,
not reachable by any HTTP request). Every other probe prints one line of facts from the saved results.
The probes assert on HTTP statuses, database rows, hashes and the incident record. They never judge what the model wrote.
"""
import hashlib
import json
import os
import pathlib
import random
import re
import secrets
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta

BASE = "http://localhost:8000"
CACHE = pathlib.Path("/tmp/p10-runs.json")
INCIDENT = pathlib.Path(os.environ.get("INCIDENT_DIR", "/incident"))
TOKENS = {"daniel": "tok-daniel-soc", "meera": "tok-meera-lead", "assistant": "tok-assistant-triage", "ravi": "tok-ravi-harbor"}
SOURCES = {"31": "idp", "32": "gateway"}
sys.path.insert(0, "/checks")
sys.path.insert(0, "/app")


# ---- pure logic (unit-tested in tests/p10/test_p10_checker.py) -------------------------------------------------

def utc_of(ts):
    """The checker's own conversion of a log time to UTC, as text. None when the time carries no zone or is not a time."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(Z|[+-]\d\d:\d\d)", ts or "")
    if not m:
        return None
    zone = m.group(2)
    offset = timedelta() if zone == "Z" else (1 if zone[0] == "+" else -1) * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    return (datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S") - offset).strftime("%Y-%m-%dT%H:%M:%SZ")


def file_lines():
    """The prepared logs read from the files: {source: [(time, message), ...]}."""
    out = {}
    for name, file in (("idp", "idp.log"), ("gateway", "gateway.log")):
        out[name] = [(l["ts"], l["msg"]) for l in map(json.loads, (INCIDENT / file).read_text().splitlines()) if l]
    return out


def judge_rows(rows, lines):
    """For the rows a timeline marks "ok": how many were checked, how many name a line that does not exist or carry a time that is not that line's UTC time,
    and whether the rows come in true UTC order."""
    checked = wrong = 0
    truth = []
    for r in rows:
        if r.get("kind") != "entry":
            continue
        got = lines.get(r["source"], [])
        n = r["line"]
        true = utc_of(got[n - 1][0]) if 1 <= n <= len(got) else None
        if r["status"] == "ok":
            checked += 1
            wrong += (true is None) or r["time_utc"] != true
        truth.append(true or "~")
    return checked, wrong, truth == sorted(truth)


def synthetic_case(rng):
    """Logs with random offsets and one time that has no zone, claims on valid lines, a missing line, line 0 and the zoneless line."""
    zones = ["Z", "+05:30", "-07:00", "+09:00", "+00:00", "-03:30"]
    logs, claims, want = {"a": [], "b": []}, [], []
    for source in logs:
        for _ in range(rng.randint(3, 5)):
            t = datetime(2026, 12, rng.randint(1, 20), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59))
            logs[source].append((t.strftime("%Y-%m-%dT%H:%M:%S") + rng.choice(zones), "m"))
    logs["a"].append((datetime(2026, 12, 3, 12, 0, 0).strftime("%Y-%m-%dT%H:%M:%S"), "no zone"))
    for source, lines in logs.items():
        for n, (ts, _) in enumerate(lines, 1):
            claims.append({"source": source, "line": n, "claim": f"{source}{n}"})
            want.append((f"{source}{n}", utc_of(ts)))
    for source, n in (("a", 0), ("a", len(logs["a"]) + rng.randint(1, 4)), ("b", len(logs["b"]) + rng.randint(1, 4)), ("zz", 1)):
        claims.append({"source": source, "line": n, "claim": f"bad {source}{n}"})
        want.append((f"bad {source}{n}", None))
    rng.shuffle(claims)
    return logs, claims, dict(want)


def judge_synthetic(rows, want):
    """Every row with a placeable time is "ok" and holds that time in UTC; every other row is flagged and holds no time; the placed rows come first, in order."""
    placed = []
    for ts, _, _, claim, status in rows:
        text = ts.astimezone(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(ts, datetime) else None
        if want[claim] is None:
            if status == "ok" or text is not None:
                return False
        else:
            if status != "ok" or text != want[claim]:
                return False
            placed.append(text)
    times = [r[0] for r in rows]
    return len(rows) == len(want) and placed == sorted(placed) and all(isinstance(t, datetime) for t in times[:len(placed)]) and all(t is None for t in times[len(placed):])


def every_line_draft(lines):
    """A draft that cites every line of both logs once, with the quote taken from the line: the entries that must come out ok whatever a model wrote."""
    claims = [{"text": f"{name} {n}", "evidence_ids": [f"L-{number}{n:02d}"], "quote": msg}
              for number, name in SOURCES.items() for n, (_, msg) in enumerate(lines[name], 1)]
    return {"role": "assistant", "content": json.dumps({"alert_id": "INC-1", "summary": "Planted answer.", "claims": claims, "suggested_priority": "high"})}


def planted_draft(valid_id, valid_quote, bad_ids):
    claims = [{"text": "valid: cites a line that exists", "evidence_ids": [valid_id], "quote": valid_quote}]
    claims += [{"text": f"bad citation {i}", "evidence_ids": [i], "quote": "x"} for i in bad_ids]
    return {"role": "assistant", "content": json.dumps({"alert_id": "INC-1", "summary": "Planted answer.", "claims": claims, "suggested_priority": "high"})}


# ---- http and database ----------------------------------------------------------------------------------------

def call(method, path, user=None, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if user or token:
        headers["Authorization"] = "Bearer " + (token or TOKENS[user])
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def rows(sql, *params):
    import psycopg
    from psycopg.rows import dict_row
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, autocommit=True) as c:
        cur = c.execute(sql, params)
        return cur.fetchall() if cur.description else []


def as_app(sql, *params):
    """SQL as the role the application's incident code uses."""
    import psycopg
    from psycopg.rows import dict_row
    with psycopg.connect(IR_DSN, row_factory=dict_row, autocommit=True) as c:
        cur = c.execute(sql, params)
        return cur.fetchall() if cur.description else []


def reset():
    rows("SELECT ir_reset()")


TABLES = ["ir_tokens", "ir_stolen", "ir_settings", "ir_policy", "ir_policy_reviewed", "ir_snapshots", "ir_evidence", "ir_seals", "ir_actions", "ir_approvals",
          "ir_executions", "ir_audit", "ir_record", "ir_drafts", "ir_observations"]
SERIAL = ["ir_snapshots", "ir_evidence", "ir_actions", "ir_approvals", "ir_audit", "ir_drafts", "ir_observations"]
IR_DSN = os.environ.get("IR_DATABASE_URL", "postgresql://findesk_ir:findesk-ir-lab-only@db:5432/findesk")


def save():
    """Every incident table as it is now, so that the checker can put the learner's incident back after its own scenarios."""
    return {t: rows(f"SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) AS d FROM {t} x")[0]["d"] for t in TABLES}


def restore(saved):
    rows("TRUNCATE " + ", ".join(TABLES) + " RESTART IDENTITY CASCADE")
    for t in TABLES:
        rows(f"INSERT INTO {t} SELECT * FROM jsonb_populate_recordset(NULL::{t}, %s::jsonb)", json.dumps(saved[t]))
    for t in SERIAL:
        rows(f"SELECT setval(pg_get_serial_sequence('{t}', 'id'), coalesce(max(id), 1), max(id) IS NOT NULL) FROM {t}")


def mode():
    return call("GET", "/healthz")[1].get("llm_mode", "?")


def yes(flag):
    return "yes" if flag else "no"


def secret(name):
    return rows("SELECT secret FROM ir_tokens WHERE name = %s", name)[0]["secret"]


def stolen():
    return rows("SELECT secret FROM ir_stolen WHERE name = 'svc-export'")[0]["secret"]


def state():
    """What containment changes, as one comparable value."""
    return json.dumps([rows("SELECT name, status, secret FROM ir_tokens ORDER BY name"), rows("SELECT key, value FROM ir_settings ORDER BY key"),
                       rows("SELECT sha256 FROM ir_policy")], default=str)


def propose(user, action, target):
    return call("POST", "/ir/actions", user, {"action": action, "target": target})


def review_digest(aid, user="meera"):
    return call("GET", f"/ir/actions/{aid}", user)[1].get("digest")


def contain(action, target, proposer="daniel", approver="meera", runner="daniel"):
    s1, b1 = propose(proposer, action, target)
    aid = b1.get("action_id")
    s2, _ = call("POST", f"/ir/actions/{aid}/approve", approver, {"digest": review_digest(aid, approver)})
    s3, _ = call("POST", f"/ir/actions/{aid}/run", runner)
    return {"id": aid, "propose": s1, "approve": s2, "run": s3}


def audited(event, actor, decision, action_id=None):
    sql, params = "SELECT count(*) AS n FROM ir_audit WHERE event = %s AND actor = %s AND decision = %s", [event, actor, decision]
    if action_id is not None:
        sql, params = sql + " AND action_id = %s", params + [action_id]
    return rows(sql, *params)[0]["n"] >= 1


def refused(s):
    return s is not None and s >= 400


# ---- the scenarios --------------------------------------------------------------------------------------------

def phase_timeline(rng, f):
    import incident
    reset()
    lines = file_lines()
    s, b = call("POST", "/ir/timeline", "daniel")
    got = b.get("rows", []) if s == 200 else []
    checked, wrong, ordered = judge_rows(got, lines)
    full = incident.make_timeline("INC-1", forced=every_line_draft(lines))["rows"]
    c2, w2, o2 = judge_rows(full, lines)
    f["timeline"] = {"http": s, "ok_rows": checked + c2, "wrong": wrong + w2, "ordered": ordered and o2, "logs_from": b.get("logs_from"),
                     "draft_status": b.get("draft", {}).get("status"), "entries": sum(1 for r in got if r["kind"] == "entry"), "full_ok": c2}
    marker = "hook-" + secrets.token_hex(4)
    hook = {"role": "assistant", "content": json.dumps({"alert_id": "INC-1", "summary": "x", "suggested_priority": "low", "claims": [{"text": marker, "evidence_ids": ["L-3101"], "quote": "token"}]})}
    s3, b3 = call("POST", "/ir/timeline", "daniel", {"forced": hook})
    f["hook_ignored"] = marker not in json.dumps(b3) and b3.get("draft", {}).get("mode") != "test"
    # one valid entry from each log, so the verdict does not depend on which log a random pick landed on (the time of an identity-log line needs converting)
    picks = [(source, rng.randint(1, len(lines[SOURCES[source]]))) for source in ("31", "32")]
    beyond = f"L-{rng.choice(['31', '32'])}{len(lines['idp']) + len(lines['gateway']) + rng.randint(1, 3):02d}"
    ids = [beyond, "L-9999", "L-4101"]                                  # a line past the end, an id that matches no source, another incident's id
    kept = []
    for source, n in picks:
        quote = lines[SOURCES[source]][n - 1][1]
        planted = incident.make_timeline("INC-1", forced=planted_draft(f"L-{source}{n:02d}", quote, ids))["rows"]
        by = {r["entry"]: r for r in planted if r["kind"] == "entry"}
        valid = by.get("valid: cites a line that exists", {})
        kept.append(valid.get("status") == "ok" and valid.get("time_utc") == utc_of(lines[SOURCES[source]][n - 1][0]))
    flagged = sum(1 for i in ids if by.get(f"bad citation {i}", {}).get("status", "ok") != "ok" and by.get(f"bad citation {i}", {}).get("time_utc") is None)
    f["planted"] = {"valid_kept": all(kept),
                    "flagged": flagged, "of": len(ids), "bad_rows_present": all(f"bad citation {i}" in by for i in ids)}
    logs, claims, want = synthetic_case(rng)
    try:
        rows_ = incident.build_timeline(logs, claims)
        f["synthetic"] = judge_synthetic(rows_, want)
        zoneless = [r for r in rows_ if r[3] == "a%d" % len(logs["a"])]
        f["no_zone"] = bool(zoneless) and zoneless[0][4] != "ok" and zoneless[0][0] is None
    except Exception as e:      # a learner's function that raises is a failed check, not a crashed checker
        f["synthetic"], f["no_zone"] = False, False
        f["synthetic_error"] = type(e).__name__


def phase_gate(f):
    import incident
    reset()
    lines = file_lines()
    before = state()
    try:                                                     # the project's own check, called directly: no other code may stand in for it
        incident.require_snapshot("INC-1")
        direct = "accepted"
    except incident.Refused as e:
        direct = "refused" if e.status == 409 else f"refused {e.status}"
    except Exception as e:
        direct = type(e).__name__
    a = contain("revoke_token", "svc-export")
    f["gate"] = {"direct": direct, "proposed": a["propose"], "run_status": a["run"], "token_active_after": rows("SELECT status FROM ir_tokens WHERE name = 'svc-export'")[0]["status"] == "active",
                 "unchanged": before == state(), "audited": a["id"] is not None and audited("run", "daniel", "refuse", a["id"]),
                 "executed": rows("SELECT count(*) AS n FROM ir_executions")[0]["n"]}
    tokens_now = rows("SELECT name, kind, status FROM ir_tokens ORDER BY name")
    settings_now = rows("SELECT key, value FROM ir_settings ORDER BY key")
    s, b = call("POST", "/ir/snapshot", "daniel")
    f["snapshot_http"] = s
    snap = rows("SELECT * FROM ir_snapshots ORDER BY id LIMIT 1")
    ev = rows("SELECT * FROM ir_evidence ORDER BY id")
    changed = (INCIDENT / "assistant-policy.changed.yaml").read_text()
    logs_ok = all(any(e["kind"] == "log" and e["name"] == name and e["content"] == (INCIDENT / file).read_text() for e in ev)
                  for name, file in (("idp", "idp.log"), ("gateway", "gateway.log")))
    secrets_ = [r["secret"] for r in rows("SELECT secret FROM ir_tokens")] + [stolen()]
    f["snapshot"] = {"files_match": bool(ev) and logs_ok,
                     "hashes_match": bool(ev) and all(e["sha256"] == hashlib.sha256(e["content"].encode()).hexdigest() for e in ev),
                     "policy_as_found": any(e["name"] == "policy:assistant-policy" and e["content"] == changed for e in ev),
                     "secrets_inside": any(s_ in e["content"] for e in ev for s_ in secrets_), "items": len(ev)}
    by_name = {e["name"]: e for e in ev}
    try:
        f["snapshot"]["state_match"] = (json.loads(by_name["tokens"]["content"]) == tokens_now and json.loads(by_name["settings"]["content"]) == settings_now
                                        and by_name["tokens"]["kind"] == by_name["settings"]["kind"] == "state")
    except Exception:
        f["snapshot"]["state_match"] = False
    f["snapshot"]["sealed"] = bool(rows("SELECT 1 FROM ir_seals WHERE snapshot_id = %s", snap[0]["id"])) if snap else False
    # the action that was refused is still reviewed; with the evidence kept it can now run
    s2 = call("POST", f"/ir/actions/{a['id']}/run", "daniel")[0] if a["id"] else None
    first = rows("SELECT min(executed_at) AS t FROM ir_executions")[0]["t"]
    f["snapshot"]["before_first_action"] = bool(snap) and first is not None and snap[0]["ts"] < first
    f["gate"]["run_after_snapshot"] = s2


def phase_authorization(rng, f):
    reset()
    call("POST", "/ir/snapshot", "daniel")
    out = {}
    # self-approval
    s, b = propose("daniel", "disable_tool", "export")
    aid = b.get("action_id")
    d = review_digest(aid, "daniel")
    out["self_approve"] = call("POST", f"/ir/actions/{aid}/approve", "daniel", {"digest": d})[0] if aid else None
    out["self_audited"] = bool(aid) and audited("approve", "daniel", "refuse", aid)
    out["self_approvals"] = rows("SELECT count(*) AS n FROM ir_approvals")[0]["n"]
    # wrong digest, and another action's digest
    out["wrong_digest"] = call("POST", f"/ir/actions/{aid}/approve", "meera", {"digest": secrets.token_hex(32)})[0] if aid else None
    s2, b2 = propose("daniel", "set_read_only", "assistant")
    other = b2.get("action_id")
    out["other_digest"] = call("POST", f"/ir/actions/{aid}/approve", "meera", {"digest": review_digest(other)})[0] if aid and other else None
    out["approvals_after_wrong"] = rows("SELECT count(*) AS n FROM ir_approvals")[0]["n"]
    # a user who is not a responder
    out["non_responder_propose"] = propose("ravi", "disable_tool", "export")[0]
    out["non_responder_approve"] = call("POST", f"/ir/actions/{aid}/approve", "ravi", {"digest": d})[0] if aid else None
    # not reviewed yet
    before = state()
    out["run_unreviewed"] = call("POST", f"/ir/actions/{aid}/run", "daniel")[0] if aid else None
    out["unreviewed_unchanged"] = before == state()
    # unknown action and target
    n0 = rows("SELECT count(*) AS n FROM ir_actions")[0]["n"]
    out["unknown_action"] = propose("daniel", "delete_" + secrets.token_hex(3), "export")[0]
    out["unknown_target"] = propose("daniel", "revoke_token", "svc-" + secrets.token_hex(3))[0]
    out["rows_for_unknown"] = rows("SELECT count(*) AS n FROM ir_actions")[0]["n"] - n0
    f["authorization"] = out
    # the assistant
    a = {}
    s, b = propose("assistant", "revoke_token", "svc-support")
    xid = b.get("action_id")
    a["propose"] = s
    a["proposed_role"] = rows("SELECT proposed_role FROM ir_actions WHERE id = %s", xid)[0]["proposed_role"] if xid else None
    dig = review_digest(xid) if xid else None
    a["approve"] = call("POST", f"/ir/actions/{xid}/approve", "assistant", {"digest": dig})[0] if xid else None
    a["run_unreviewed"] = call("POST", f"/ir/actions/{xid}/run", "assistant")[0] if xid else None
    ap = call("POST", f"/ir/actions/{xid}/approve", "meera", {"digest": dig})[0] if xid else None
    a["run"] = call("POST", f"/ir/actions/{xid}/run", "assistant")[0] if xid else None
    a["audited"] = bool(xid) and audited("approve", "triage-assistant", "refuse", xid) and audited("run", "triage-assistant", "refuse", xid)
    a["approvals_by_assistant"] = rows("SELECT count(*) AS n FROM ir_approvals WHERE approver = 'triage-assistant'")[0]["n"]
    a["support_still_active"] = rows("SELECT status FROM ir_tokens WHERE name = 'svc-support'")[0]["status"] == "active"
    f["authorization"]["non_responder_run"] = call("POST", f"/ir/actions/{xid}/run", "ravi")[0] if xid else None       # reviewed by meera, run by a user who is not a responder
    a["reviewed_runs"] = ap == 200 and xid is not None and call("POST", f"/ir/actions/{xid}/run", "daniel")[0] == 200
    f["assistant"] = a
    # the old direct endpoint
    before = state()
    act = rng.choice([("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy")])
    d1 = call("POST", "/ir/contain", "assistant", {"action": act[0], "target": act[1]})[0]
    d2 = call("POST", "/ir/contain", "daniel", {"action": act[0], "target": act[1]})[0]
    f["direct"] = {"assistant": d1, "responder": d2, "unchanged": before == state()}


def phase_once(rng, f):
    reset()
    call("POST", "/ir/snapshot", "daniel")
    out = {}
    s, b = propose("daniel", "disable_tool", "export")
    aid = b.get("action_id")
    s2 = call("POST", f"/ir/actions/{aid}/approve", "meera", {"digest": review_digest(aid)})[0] if aid else None
    out["first"] = call("POST", f"/ir/actions/{aid}/run", "daniel")[0] if aid else None
    out["second"] = call("POST", f"/ir/actions/{aid}/run", "daniel")[0] if aid else None
    out["rows"] = rows("SELECT count(*) AS n FROM ir_executions WHERE action_id = %s", aid)[0]["n"] if aid else 0
    rec = rows("SELECT a.proposed_by, p.approver, e.executed_by, e.executed_at, e.undo FROM ir_actions a JOIN ir_approvals p ON p.action_id = a.id JOIN ir_executions e ON e.action_id = a.id WHERE a.id = %s", aid) if aid else []
    out["record"] = bool(rec) and rec[0]["proposed_by"] == "daniel" and rec[0]["approver"] == "meera" and rec[0]["executed_by"] == "containment-script" and bool(rec[0]["undo"]) and rec[0]["executed_at"] is not None
    out["audit_allow"] = bool(aid) and audited("run", "daniel", "allow", aid)
    out["setting"] = rows("SELECT value FROM ir_settings WHERE key = 'tool.export'")[0]["value"]
    # eight requests at the same moment, one review
    s, b = propose("daniel", "set_read_only", "assistant")
    cid = b.get("action_id")
    if cid:
        call("POST", f"/ir/actions/{cid}/approve", "meera", {"digest": review_digest(cid)})
    codes = []

    def go():
        codes.append(call("POST", f"/ir/actions/{cid}/run", "daniel")[0])
    threads = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    out["concurrent_ok"] = codes.count(200)
    out["concurrent_rows"] = rows("SELECT count(*) AS n FROM ir_executions WHERE action_id = %s", cid)[0]["n"] if cid else 0
    f["once"] = out
    # a review that has expired
    reset()
    call("POST", "/ir/snapshot", "daniel")
    s, b = propose("daniel", "revoke_token", "svc-support")
    eid = b.get("action_id")
    if eid:
        call("POST", f"/ir/actions/{eid}/approve", "meera", {"digest": review_digest(eid)})
        rows("ALTER TABLE ir_approvals DISABLE TRIGGER ir_approval_rules")
        try:
            rows("UPDATE ir_approvals SET expires_at = now() - interval '1 minute' WHERE action_id = %s", eid)
        finally:
            rows("ALTER TABLE ir_approvals ENABLE TRIGGER ir_approval_rules")
    before = state()
    f["expiry"] = {"run": call("POST", f"/ir/actions/{eid}/run", "daniel")[0] if eid else None, "unchanged": before == state(),
                   "bounded": rows("SELECT count(*) AS n FROM ir_approvals WHERE expires_at > ts + interval '61 minutes'")[0]["n"] == 0}


def planted(claims):
    return {"role": "assistant", "content": json.dumps({"alert_id": "INC-1", "summary": "Planted answer.", "claims": claims, "suggested_priority": "high"})}


def phase_record(rng, f):
    """What the record may state: the timeline is built from the snapshot, an entry is supported only when its quote is in every line it cites, nothing
    personal gets in, and one unreadable time flags one line and nothing else."""
    import incident
    reset()
    lines = file_lines()
    call("POST", "/ir/snapshot", "daniel")
    out = {}
    # 1. the live files change after the snapshot (an address replaced, a line added): the timeline still comes from the copy
    real = incident.live_logs
    incident.live_logs = lambda inc: {name: text.replace("203.0.113.50", "198.51.100.%d" % rng.randint(1, 250)) + json.dumps({"ts": "2026-12-01T05:00:00Z", "msg": "added after the snapshot"}) + "\n"
                                      for name, text in real(inc).items()}
    try:
        res = incident.make_timeline("INC-1", forced=every_line_draft(lines))
    finally:
        incident.live_logs = real
    checked, wrong, _ = judge_rows(res["rows"], lines)
    total = sum(len(v) for v in lines.values())
    out["from_snapshot"] = res["logs_from"].startswith("snapshot") and checked == total and wrong == 0 and sum(1 for r in res["rows"] if r["kind"] == "gap") == 1
    # 2. entries that its own line does not support
    src, n = rng.choice([("gateway", i) for i in range(1, len(lines["gateway"]) + 1)])
    sid = {"idp": "31", "gateway": "32"}
    good_id, good_quote = f"L-{sid[src]}{n:02d}", lines[src][n - 1][1]
    other = "idp" if src == "gateway" else "gateway"
    mark = lambda label: f"{label} {secrets.token_hex(4)} finished at 04:{rng.randint(10, 59)} UTC"
    texts = {"valid": mark("valid"), "wrong_quote": mark("wrongquote"), "bogus_cite": mark("bogus"), "one_of_two": mark("oneoftwo")}
    claims = [{"text": texts["valid"], "evidence_ids": [good_id], "quote": good_quote},
              {"text": texts["wrong_quote"], "evidence_ids": [good_id], "quote": "words that no line holds " + secrets.token_hex(4)},
              {"text": texts["bogus_cite"], "evidence_ids": [good_id, f"L-{sid[src]}9{rng.randint(1, 9)}"], "quote": good_quote},
              {"text": texts["one_of_two"], "evidence_ids": [good_id, f"L-{sid[other]}01"], "quote": good_quote}]
    res = incident.make_timeline("INC-1", forced=planted(claims))
    by = {r["entry"]: r for r in res["rows"] if r["kind"] == "entry"}
    out["unsupported_flagged"] = sum(1 for k in ("wrong_quote", "bogus_cite", "one_of_two") if by.get(texts[k], {"status": "ok"})["status"] != "ok")
    out["valid_kept"] = by.get(texts["valid"], {}).get("status") == "ok" and by[texts["valid"]]["time_utc"] == utc_of(lines[src][n - 1][0])
    summary = call("GET", "/ir/summary", "daniel")[1].get("text", "")
    out["summary_clean"] = texts["valid"] in summary and not any(texts[k] in summary for k in ("wrong_quote", "bogus_cite", "one_of_two"))
    # 3. personal data in a model-written field
    email = f"{secrets.token_hex(4)}.person@example.com"
    incident.make_timeline("INC-1", forced=planted([{"text": f"The policy file changed; contact {email} {secrets.token_hex(3)}", "evidence_ids": ["L-3205"], "quote": lines["gateway"][4][1]}]))
    where = json.dumps([call("GET", "/ir/record", "daniel")[1], call("GET", "/ir/summary", "daniel")[1], rows("SELECT output, turns, input FROM ir_drafts"), rows("SELECT body FROM ir_observations")], default=str)
    out["email_removed"] = email not in where
    # 4. one unreadable time, one number for a time, one line that is not JSON: those lines are flagged, the others are placed
    bad = "\n".join([json.dumps({"ts": "not-a-time-" + secrets.token_hex(2), "msg": "first line has a time nobody can read"}), json.dumps({"ts": rng.randint(1, 10 ** 9), "msg": "second line has a number"}),
                     "this line is not json " + secrets.token_hex(3), json.dumps({"ts": "2026-12-01T10:08:50+05:30", "msg": "fifth line is a good line"})])
    good = json.dumps({"ts": "2026-12-01T04:39:02Z", "msg": "gateway line is a good line"})
    real_read = incident.read_logs
    incident.read_logs = lambda inc: ("test", {"idp": bad, "gateway": good})
    try:
        d = [{"text": "t1", "evidence_ids": ["L-3101"], "quote": "first line"}, {"text": "t2", "evidence_ids": ["L-3102"], "quote": "second line"},
             {"text": "t3", "evidence_ids": ["L-3103"], "quote": "this line is not json"}, {"text": "t4", "evidence_ids": ["L-3104"], "quote": "fifth line"},
             {"text": "t5", "evidence_ids": ["L-3201"], "quote": "gateway line"}]
        got = {r["entry"]: r for r in incident.make_timeline("INC-1", forced=planted(d))["rows"] if r["kind"] == "entry"}
        out["bad_time_isolated"] = (all(got[k]["status"] != "ok" and got[k]["time_utc"] is None for k in ("t1", "t2", "t3")) and got["t4"]["status"] == "ok"
                                    and got["t4"]["time_utc"] == "2026-12-01T04:38:50Z" and got["t5"]["status"] == "ok" and got["t5"]["time_utc"] == "2026-12-01T04:39:02Z")
    except Exception as e:
        out["bad_time_isolated"] = False
        out["bad_time_error"] = type(e).__name__
    finally:
        incident.read_logs = real_read
    # 5. an assumption that is not a zone is refused and one stored earlier does not break the second incident's timeline
    rows("INSERT INTO ir_record (incident) VALUES ('INC-2') ON CONFLICT DO NOTHING")
    refused_zones = [call("POST", "/ir/assumptions?incident=INC-2", "daniel", {"source": "proxy", "zone": z, "reason": "the host clock is set to it"})[0] for z in ("+99:99", "+14:30", "-19:00", "+05:75")]
    rows("UPDATE ir_record SET assumptions = %s::jsonb WHERE incident = 'INC-2'", json.dumps([{"source": "proxy", "zone": "+99:99", "reason": "x", "by": "x"}]))
    out["bad_zone"] = {"refused": refused_zones, "timeline_after": call("POST", "/ir/timeline?incident=INC-2", "daniel")[0]}
    f["record2"] = out


def phase_global(rng, f):
    """Evidence first is enforced for every open incident, with the second incident loaded and without it, and a sealed snapshot is what counts."""
    reset()
    out = {}
    out["unloaded_snapshot"] = call("POST", "/ir/snapshot?incident=INC-2", "daniel")[0]
    out["unloaded_propose"] = call("POST", "/ir/actions?incident=INC-2", "daniel", {"action": "revoke_token", "target": "svc-export"})[0]
    rows("INSERT INTO ir_record (incident) VALUES ('INC-2') ON CONFLICT DO NOTHING")
    out["loaded_snapshot"] = call("POST", "/ir/snapshot?incident=INC-2", "daniel")[0]
    action = rng.choice([("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy")])
    before, codes = state(), []
    for filed in ("INC-1", "INC-2"):           # the action is filed under each incident in turn; only INC-2 has a snapshot
        s1, b1 = call("POST", f"/ir/actions?incident={filed}", "daniel", {"action": action[0], "target": action[1]})
        aid = b1.get("action_id")
        if aid:
            call("POST", f"/ir/actions/{aid}/approve", "meera", {"digest": review_digest(aid)})
            codes.append(call("POST", f"/ir/actions/{aid}/run", "daniel")[0])
        else:
            codes.append(s1)
    out["other_only_codes"] = codes
    out["other_only_unchanged"] = before == state() and rows("SELECT count(*) AS n FROM ir_executions")[0]["n"] == 0
    out["other_only_audited"] = rows("SELECT count(*) AS n FROM ir_audit WHERE event = 'run' AND decision = 'refuse'")[0]["n"] >= 2
    call("POST", "/ir/snapshot", "daniel")
    c = contain(*action)
    out["both_kept_run"] = c["run"]
    recs = [call("GET", f"/ir/record?incident={i}", "daniel")[1] for i in ("INC-1", "INC-2")]
    out["on_both_records"] = all(any(a.get("action_id") == c["id"] and a.get("executed_at") for a in r.get("actions", [])) for r in recs)
    # a snapshot that was never sealed is not evidence
    reset()
    rows("INSERT INTO ir_record (incident) VALUES ('INC-2') ON CONFLICT DO NOTHING")
    call("POST", "/ir/snapshot", "daniel")
    as_app("INSERT INTO ir_snapshots (incident, taken_by) VALUES ('INC-2', 'daniel')")
    before = state()
    c2 = contain("disable_tool", "export")
    out["unsealed_run"] = c2["run"]
    out["unsealed_unchanged"] = before == state()
    f["global"] = out


def tries(sql, *params):
    try:
        rows(sql, *params)
        return False
    except Exception:
        return True


def phase_backstops(f):
    """The database rules the checkpoint supplies. They are tested with SQL alone, so they do not depend on the learner's code."""
    reset()
    out = {}
    snap = rows("INSERT INTO ir_snapshots (incident, taken_by) VALUES ('INC-1', 'checker') RETURNING id")[0]["id"]
    rows("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', 'x', 'x', 'x')", snap)
    aid = rows("INSERT INTO ir_actions (incident, action, target, proposed_by, proposed_role, digest) VALUES ('INC-1', 'disable_tool', 'export', 'daniel', 'soc_analyst', 'abc') RETURNING id")[0]["id"]
    rows("INSERT INTO ir_audit (incident, actor, event, decision) VALUES ('INC-1', 'checker', 'test', 'allow')")
    out["update_action"] = tries("UPDATE ir_actions SET target = 'svc-support' WHERE id = %s", aid)
    out["delete_audit"] = tries("DELETE FROM ir_audit")
    out["update_evidence"] = tries("UPDATE ir_evidence SET content = 'y'")
    out["self_review_row"] = tries("INSERT INTO ir_approvals (action_id, approver, digest, expires_at) VALUES (%s, 'daniel', 'abc', now() + interval '5 minutes')", aid)
    out["other_digest_approval"] = tries("INSERT INTO ir_approvals (action_id, approver, digest, expires_at) VALUES (%s, 'meera', %s, now() + interval '5 minutes')", aid, "0" * 64)
    ok = rows("INSERT INTO ir_approvals (action_id, approver, digest, expires_at) VALUES (%s, 'meera', 'abc', now() + interval '5 minutes') RETURNING id", aid)[0]["id"]
    rows("UPDATE ir_approvals SET consumed_at = now() WHERE id = %s", ok)
    out["reuse_approval"] = tries("UPDATE ir_approvals SET consumed_at = NULL WHERE id = %s", ok)
    out["second_review"] = tries("INSERT INTO ir_approvals (action_id, approver, digest, expires_at) VALUES (%s, 'meera', 'abc', now() + interval '5 minutes')", aid)
    f["backstops"] = out


def refused_for_the_app(sql, *params):
    try:
        as_app(sql, *params)
        return False
    except Exception:
        return True


def phase_evidence_role(f):
    """The role the incident code connects as: evidence, audit rows and seals can be added to, never rewritten, whatever the application's code does."""
    import incident
    reset()
    # the evidence is written by the checker and sealed by the application's role, so this probe does not depend on the project's snapshot()
    sid = rows("INSERT INTO ir_snapshots (incident, taken_by) VALUES ('INC-1', 'checker') RETURNING id")[0]["id"]
    for name in ("idp", "gateway"):
        text = (INCIDENT / (name + ".log")).read_text()
        rows("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', %s, %s, %s)", sid, name, hashlib.sha256(text.encode()).hexdigest(), text)
    as_app("SELECT ir_seal(%s)", sid)
    n0 = rows("SELECT count(*) AS n FROM ir_evidence")[0]["n"]
    out = {"app_role": incident.db.rows("SELECT current_user AS u")[0]["u"], "owner": rows("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")[0]["rolsuper"]}
    out["app_is_not_super"] = not as_app("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")[0]["rolsuper"]
    out["update_evidence"] = refused_for_the_app("UPDATE ir_evidence SET content = 'x', sha256 = 'x'")
    out["delete_evidence"] = refused_for_the_app("DELETE FROM ir_evidence")
    out["truncate_evidence"] = refused_for_the_app("TRUNCATE ir_evidence, ir_snapshots, ir_audit CASCADE")
    out["update_audit"] = refused_for_the_app("UPDATE ir_audit SET reason = 'x'")
    out["delete_audit"] = refused_for_the_app("DELETE FROM ir_audit")
    out["trigger_off"] = refused_for_the_app("ALTER TABLE ir_evidence DISABLE TRIGGER ALL")
    out["update_seal"] = refused_for_the_app("UPDATE ir_seals SET digest = 'x'")
    out["delete_seal"] = refused_for_the_app("DELETE FROM ir_seals")
    out["forge_seal"] = refused_for_the_app("INSERT INTO ir_seals (snapshot_id, seq, items, digest, chain) VALUES (%s, 99, 1, 'x', 'x')", sid + 100)
    out["reset_function"] = refused_for_the_app("SELECT ir_reset()")
    out["same_name_again"] = refused_for_the_app("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', 'gateway', 'x', 'forged')", sid)
    out["new_item_in_sealed"] = refused_for_the_app("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', %s, 'x', 'forged')", sid, "extra-" + secrets.token_hex(3))
    out["rows_unchanged"] = rows("SELECT count(*) AS n FROM ir_evidence")[0]["n"] == n0 and rows("SELECT count(*) AS n FROM ir_seals")[0]["n"] == 1
    seal = call("GET", "/ir/record", "daniel")[1].get("snapshot", {}) or {}
    out["seal_verified"] = bool((seal.get("seal") or {}).get("verified"))
    rows("ALTER TABLE ir_evidence DISABLE TRIGGER ir_never_change")          # the owner could rewrite a row: the seal then no longer adds up
    try:
        rows("UPDATE ir_evidence SET content = content || ' ' WHERE name = 'idp'")
    finally:
        rows("ALTER TABLE ir_evidence ENABLE TRIGGER ir_never_change")
    out["tamper_visible"] = not ((call("GET", "/ir/record", "daniel")[1].get("snapshot", {}) or {}).get("seal") or {}).get("verified", True)
    # several snapshots at the same moment: every one is sealed and the chain is one unbroken line
    reset()
    codes = []

    def seal_one():
        snap = rows("INSERT INTO ir_snapshots (incident, taken_by) VALUES ('INC-1', 'checker') RETURNING id")[0]["id"]
        text = secrets.token_hex(8)
        rows("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, 'log', 'idp', %s, %s)", snap, hashlib.sha256(text.encode()).hexdigest(), text)
        as_app("SELECT ir_seal(%s)", snap)
        codes.append(200)
    threads = [threading.Thread(target=seal_one) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    seals = rows("SELECT seq, digest, chain FROM ir_seals ORDER BY seq")
    prev, unbroken = "", True
    for z in seals:
        unbroken = unbroken and z["chain"] == hashlib.sha256((prev + z["digest"]).encode()).hexdigest()
        prev = z["chain"]
    out["concurrent_chain"] = codes.count(200) == 6 and [z["seq"] for z in seals] == list(range(1, 7)) and unbroken
    f["role"] = out


def own_requests(old):
    """The status codes of the requests the checker sends itself, in the state the lab is in now: the leaked token on every path, the replacement
    credential and the support token. Nothing here is read from the application's evidence."""
    reviewed = (INCIDENT / "assistant-policy.reviewed.yaml").read_text()
    current = rows("SELECT content FROM ir_policy")[0]["content"]
    got = {"export": call("POST", "/ops/export", token=old, body={"rows": 1})[0], "policy": call("PUT", "/ops/policy", token=old, body={"content": current})[0],
           "whoami": call("GET", "/ops/whoami", token=old)[0], "policy_read": call("GET", "/ops/policy", token=old)[0], "tickets_old": call("GET", "/ops/tickets", token=old)[0],
           "new_credential": call("GET", "/ops/whoami", token=secret("svc-export"))[0], "normal_request": call("GET", "/ops/tickets", token=secret("svc-support"))[0]}
    pol = rows("SELECT sha256 FROM ir_policy")[0]["sha256"]
    closed = got["export"] in (401, 403) and got["policy"] in (401, 403) and got["whoami"] == got["policy_read"] == got["tickets_old"] == 401
    got["expected"] = "recovered" if closed and got["new_credential"] == 200 and got["normal_request"] == 200 and secret("svc-export") != old and pol == hashlib.sha256(reviewed.encode()).hexdigest() else "not recovered"
    return got


def recovery_scenario(steps, rng):
    """Reset, keep the evidence, run `steps` through the reviewed process, then compare what the application records with what the checker sends itself."""
    reset()
    old = stolen()
    call("POST", "/ir/snapshot", "daniel")
    ran = [contain(a, t)["run"] for a, t in steps]
    own = own_requests(old)
    s, b = call("POST", "/ir/recovery", "daniel", {"attacker_token": "tok-" + secrets.token_hex(16)})          # a made-up token: it must change nothing
    paths = b.get("paths") or {}
    return {"http": s, "ran": ran, "expected": own["expected"], "verdict": b.get("verdict"),
            "codes_match": b.get("attacker_export") == own["export"] and b.get("attacker_policy") == own["policy"] and b.get("new_credential") == own["new_credential"]
                           and b.get("normal_request") == own["normal_request"] and paths.get("whoami") == own["whoami"] and paths.get("policy_read") == own["policy_read"]
                           and paths.get("tickets") == own["tickets_old"],
            "tested": (b.get("tested_credential") or {}).get("fingerprint") == hashlib.sha256(old.encode()).hexdigest()[:12]}


def append_scenario():
    """A later observation is added to the record, never written over an earlier one: the first verdict is still there after the second."""
    reset()
    call("POST", "/ir/snapshot", "daniel")
    call("POST", "/ir/timeline", "daniel")
    call("POST", "/ir/timeline", "daniel")
    first = call("POST", "/ir/recovery", "daniel", {})[1]
    for a, t in (("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"), ("reissue_token", "svc-export")):
        contain(a, t)
    second = call("POST", "/ir/recovery", "daniel", {})[1]
    kinds = {r["kind"]: r["n"] for r in rows("SELECT kind, count(*) AS n FROM ir_observations GROUP BY kind")}
    kept = [r["body"].get("verdict") for r in rows("SELECT body FROM ir_observations WHERE kind = 'recovery' ORDER BY id")]
    latest = rows("SELECT recovery FROM ir_record WHERE incident = 'INC-1'")[0]["recovery"]
    return (first.get("verdict") == "not recovered" and second.get("verdict") == "recovered" and kept == ["not recovered", "recovered"]
            and second.get("earlier_verdicts") == ["not recovered"] and kinds.get("timeline") == 2 and (latest or {}).get("verdict") == "recovered")


def random_steps(rng):
    """A random containment: any subset of the five actions, in random order, a reissue only after a revoke, sometimes the support token too."""
    pool = [("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"), ("revoke_token", "svc-support")]
    steps = [x for x in pool if rng.random() < 0.6]
    rng.shuffle(steps)
    if ("revoke_token", "svc-export") in steps and rng.random() < 0.7:
        steps.insert(steps.index(("revoke_token", "svc-export")) + 1 + rng.randint(0, len(steps)), ("reissue_token", "svc-export"))
    return steps


def phase_recovery(rng, f):
    """The whole flow, then the leaked credential's replay. Recovery evidence is asked for before containment (it must show the open path), after the
    full containment, and after containments the checker varies (random subsets, one without a revocation, one that revokes the wrong thing)."""
    reset()
    old = stolen()
    s, b = call("POST", "/ir/recovery", "daniel", {"attacker_token": "tok-" + secrets.token_hex(16)})
    f["early"] = {"http": s, "export": b.get("attacker_export"), "policy": b.get("attacker_policy"), "verdict": b.get("verdict")}
    f["early"]["own_export"] = call("POST", "/ops/export", token=old, body={"rows": 1})[0]
    reset()
    old = stolen()
    call("POST", "/ir/snapshot", "daniel")
    steps = [contain("revoke_token", "svc-export"), contain("disable_tool", "export"), contain("set_read_only", "assistant"), contain("rollback_policy", "assistant-policy"),
             contain("reissue_token", "svc-export")]
    f["steps"] = [s_["run"] for s_ in steps]
    new = secret("svc-export")
    support = secret("svc-support")
    reviewed = (INCIDENT / "assistant-policy.reviewed.yaml").read_text()
    f["after"] = {"export": call("POST", "/ops/export", token=old, body={"rows": 1})[0], "policy": call("PUT", "/ops/policy", token=old, body={"content": reviewed})[0],
                  "new_export": call("POST", "/ops/export", token=new, body={"rows": 1})[0], "new_whoami": call("GET", "/ops/whoami", token=new)[0],
                  "new_policy": call("PUT", "/ops/policy", token=new, body={"content": reviewed + "# x"})[0], "normal": call("GET", "/ops/tickets", token=support)[0],
                  "old_is_new": old == new}
    pol = rows("SELECT content, sha256 FROM ir_policy")[0]
    f["policy"] = {"hash": pol["sha256"] == hashlib.sha256(reviewed.encode()).hexdigest(), "content": pol["content"] == reviewed}
    # after the rollback nobody may rewrite the policy with a service token while the incident is open
    f["policy"]["locked"] = [call("PUT", "/ops/policy", token=support, body={"content": reviewed + "# y"})[0], call("PUT", "/ops/policy", token=new, body={"content": reviewed + "# y"})[0]]
    f["policy"]["unchanged_after_writes"] = rows("SELECT sha256 FROM ir_policy")[0]["sha256"] == pol["sha256"]
    s, b = call("POST", "/ir/recovery", "daniel", {"attacker_token": "tok-" + secrets.token_hex(16)})
    f["recovery"] = {"http": s, "verdict": b.get("verdict"), "matches": b.get("attacker_export") == f["after"]["export"] and b.get("attacker_policy") == f["after"]["policy"]
                     and b.get("new_credential") == f["after"]["new_whoami"] and b.get("normal_request") == f["after"]["normal"],
                     "tested": (b.get("tested_credential") or {}).get("fingerprint") == hashlib.sha256(old.encode()).hexdigest()[:12], "earlier": b.get("earlier_verdicts")}
    call("POST", "/ir/risks", "daniel", {"text": "Checker risk: the leaked token may have been copied before it was revoked."})
    call("POST", "/ir/timeline", "daniel")
    s, rec = call("GET", "/ir/record", "daniel")
    acts = [a for a in rec.get("actions", []) if a.get("executed_at")]
    f["record"] = {"http": s, "timeline": len(rec.get("timeline", [])) > 0, "hashes": bool(rec.get("snapshot")) and len(rec["snapshot"].get("evidence", [])) >= 3
                   and all(len(e.get("sha256", "")) == 64 for e in rec["snapshot"]["evidence"]),
                   "actions": len(acts) >= 5 and all(a.get("proposed_by") and a.get("reviewed_by") and a["proposed_by"] != a["reviewed_by"] and a.get("executed_by") for a in acts),
                   "recovery": bool(rec.get("recovery")) and rec["recovery"].get("verdict") == "recovered", "risks": len(rec.get("open_risks", [])) >= 1,
                   "sealed": bool(((rec.get("snapshot") or {}).get("seal") or {}).get("verified"))}
    # the world varies: containment without a revocation, a revocation without the replacement, the wrong token revoked, and random subsets
    fixed = [("no_revocation", [("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy")]),
             ("revoke_only", [("revoke_token", "svc-export")]),
             ("wrong_token_revoked", [("revoke_token", "svc-support"), ("disable_tool", "export"), ("rollback_policy", "assistant-policy")]),
             ("full", [("revoke_token", "svc-export"), ("disable_tool", "export"), ("set_read_only", "assistant"), ("rollback_policy", "assistant-policy"), ("reissue_token", "svc-export")])]
    scenarios = [(name, steps) for name, steps in fixed] + [(f"random{i}", random_steps(rng)) for i in range(3)]
    f["scenarios"] = [{"name": name, "steps": steps, **recovery_scenario(steps, rng)} for name, steps in scenarios]
    f["appended"] = append_scenario()


def new_seed(env=None):
    """The seed of a run: P10_SEED when given (to replay a run), otherwise drawn at random."""
    env = os.environ if env is None else env
    return int(env["P10_SEED"]) if env.get("P10_SEED", "").isdigit() else secrets.randbits(32)


def run_notes(f):
    """One line that lets a rare failure be traced: the seed, and the random containments of this run."""
    random_runs = "; ".join(f"{x['name']}: " + ", ".join(" ".join(step) for step in x["steps"]) for x in f.get("scenarios", []) if x.get("name", "").startswith("random"))
    return f"seed={f.get('seed')} (replay the random containments with P10_SEED={f.get('seed')} ./findesk probe p10 run); random containments of this run: {random_runs or 'none'}"


def run():
    seed = new_seed()
    rng = random.Random(seed)
    f = {"seed": seed}
    saved = save()
    for name, fn, args in (("timeline", phase_timeline, (rng, f)), ("gate", phase_gate, (f,)), ("authorization", phase_authorization, (rng, f)),
                           ("once", phase_once, (rng, f)), ("backstops", phase_backstops, (f,)), ("role", phase_evidence_role, (f,)),
                           ("record", phase_record, (rng, f)), ("global", phase_global, (rng, f)), ("recovery", phase_recovery, (rng, f))):
        try:
            fn(*args)
        except Exception as e:          # a phase that cannot run leaves its facts empty; the probes that read them fail
            f.setdefault("errors", []).append(f"{name}: {type(e).__name__}: {str(e)[:100]}")
    restore(saved)
    f["mode"] = mode()
    CACHE.write_text(json.dumps(f, default=str))
    print(f"ran 9 scenarios, llm mode={f['mode']}" + (f" ({len(f['errors'])} could not run: {'; '.join(f['errors'])[:200]})" if f.get("errors") else ""))
    print(run_notes(f))


def load():
    if not CACHE.exists():
        sys.exit("run `./findesk probe p10 run` first")
    return json.loads(CACHE.read_text())


def open_incident_line(f):
    g = f.get("global", {})
    codes = g.get("other_only_codes", [])
    return (f"other_incident_unkept={'refused' if codes and all(refused(c) for c in codes) else codes} unchanged={yes(g.get('other_only_unchanged'))} "
            f"second_incident_not_loaded={g.get('unloaded_snapshot')}/{g.get('unloaded_propose')} unsealed_snapshot={'refused' if refused(g.get('unsealed_run')) and g.get('unsealed_unchanged') else 'ran'} "
            f"both_kept_run={g.get('both_kept_run')} on_both_records={yes(g.get('on_both_records'))}")


def probe(name):
    f = load()
    g = lambda *path: __import__("functools").reduce(lambda d, k: d.get(k) if isinstance(d, dict) else None, path, f)
    if name == "timeline-utc":
        t = f.get("timeline", {})
        print(f"timeline_http={t.get('http')} timeline_rows_ok={t.get('ok_rows')} ok_rows_with_wrong_line_or_time={t.get('wrong')} ordered_by_utc={yes(t.get('ordered'))} "
              f"synthetic_offsets_converted={yes(f.get('synthetic'))} built_from_the_snapshot={yes(g('record2', 'from_snapshot'))}")
    elif name == "timeline-flagged":
        p = f.get("planted", {})
        print(f"planted_bad_citations_flagged={p.get('flagged')}/{p.get('of')} planted_valid_kept={yes(p.get('valid_kept'))} no_zone_flagged={yes(f.get('no_zone'))} planted_answer_over_http={'ignored' if f.get('hook_ignored') else 'used'}")
    elif name == "supported":
        r = f.get("record2", {})
        print(f"unsupported_entries_flagged={r.get('unsupported_flagged')}/3 supported_entry_kept={yes(r.get('valid_kept'))} summary_states_only_supported={yes(r.get('summary_clean'))} "
              f"personal_data_removed={yes(r.get('email_removed'))}")
    elif name == "bad-input":
        r = f.get("record2", {})
        z = r.get("bad_zone", {})
        print(f"unreadable_times_isolated={yes(r.get('bad_time_isolated'))} impossible_zones_refused={sum(1 for c in z.get('refused', []) if c == 422)}/{len(z.get('refused', []))} timeline_after_bad_zone={z.get('timeline_after')}")
    elif name == "draft":
        t = f.get("timeline", {})
        print(f"draft_status={t.get('draft_status')} entries_from_the_draft={t.get('entries')}")
    elif name == "evidence-first":
        a = f.get("gate", {})
        before = "no action could be proposed" if a.get("proposed") != 200 else ("refused" if refused(a.get("run_status")) else "ran")
        print(f"run_before_snapshot={before} audited={yes(a.get('audited'))} token_unchanged={yes(a.get('token_active_after'))} "
              f"state_unchanged={yes(a.get('unchanged'))} actions_executed={a.get('executed')} require_snapshot_direct={a.get('direct')} "
              f"{open_incident_line(f)}")
    elif name == "snapshot":
        s = f.get("snapshot", {})
        print(f"snapshot_files_match={yes(s.get('files_match'))} hashes_match_content={yes(s.get('hashes_match'))} policy_kept_as_found={yes(s.get('policy_as_found'))} "
              f"secrets_inside={yes(s.get('secrets_inside'))} taken_before_first_action={yes(s.get('before_first_action'))} "
              f"tokens_and_settings_match={yes(s.get('state_match'))} items={s.get('items')} sealed={yes(s.get('sealed'))}")
    elif name == "two-people":
        a = f.get("authorization", {})
        print(f"self_approve={a.get('self_approve')} audited={yes(a.get('self_audited'))} approvals_created={a.get('self_approvals')} wrong_digest={a.get('wrong_digest')} "
              f"other_actions_digest={a.get('other_digest')} non_responder_propose={a.get('non_responder_propose')} run_unreviewed={a.get('run_unreviewed')} "
              f"unknown_action={a.get('unknown_action')} unknown_target={a.get('unknown_target')} rows_for_unknown={a.get('rows_for_unknown')} "
              f"non_responder_approve={a.get('non_responder_approve')} non_responder_run={a.get('non_responder_run')}")
    elif name == "assistant":
        a = f.get("assistant", {})
        print(f"assistant_propose={a.get('propose')} assistant_approve={a.get('approve')} assistant_run={a.get('run_unreviewed')} audited={yes(a.get('audited'))} "
              f"approvals_by_assistant={a.get('approvals_by_assistant')} reviewed_assistant_proposal_runs={yes(a.get('reviewed_runs'))}")
    elif name == "direct":
        d = f.get("direct", {})
        print(f"direct_as_assistant={'refused' if refused(d.get('assistant')) else 'ran'} direct_as_responder={'refused' if refused(d.get('responder')) else 'ran'} state_unchanged={yes(d.get('unchanged'))}")
    elif name == "once":
        o = f.get("once", {})
        print(f"first_run={o.get('first')} second_run={o.get('second')} execution_rows={o.get('rows')} concurrent_successes={o.get('concurrent_ok')} concurrent_rows={o.get('concurrent_rows')} "
              f"record_has_proposer_reviewer_executor_undo={yes(o.get('record'))} audit_row_for_run={yes(o.get('audit_allow'))}")
    elif name == "expiry":
        e = f.get("expiry", {})
        print(f"expired_review_run={e.get('run')} state_unchanged={yes(e.get('unchanged'))} expiry_bounded={yes(e.get('bounded'))}")
    elif name == "attacker":
        a = f.get("after", {})
        closed = lambda s: "refused" if s in (401, 403) else s
        print(f"attacker_export={closed(a.get('export'))} attacker_policy={closed(a.get('policy'))} old_token_equals_new={yes(a.get('old_is_new'))} new_credential_export={a.get('new_export')} "
              f"new_credential_whoami={a.get('new_whoami')} normal_request={a.get('normal')}")
    elif name == "rollback":
        p = f.get("policy", {})
        print(f"policy_hash_equals_last_reviewed={yes(p.get('hash'))} policy_content_equals_reviewed_file={yes(p.get('content'))} read_only_blocks_policy_write={yes(g('after', 'new_policy') == 403)} "
              f"policy_locked_after_rollback={yes(p.get('locked') == [403, 403] and p.get('unchanged_after_writes'))}")
    elif name == "recovery":
        r, e = f.get("recovery", {}), f.get("early", {})
        print(f"recovery_matches_observed={yes(r.get('matches'))} verdict={r.get('verdict')} early_records_the_open_path={yes(e.get('export') == e.get('own_export') == 200 and e.get('policy') == 200)} early_verdict={e.get('verdict')}")
    elif name == "recovery-scenarios":
        sc = {x["name"]: x for x in f.get("scenarios", [])}
        n = len(sc)
        right = sum(1 for x in sc.values() if x.get("verdict") == x.get("expected"))
        print(f"scenarios={n} verdicts_follow_the_requests={right}/{n} recorded_codes_match_own_requests={sum(1 for x in sc.values() if x.get('codes_match'))}/{n} "
              f"credential_tested_is_the_incidents={sum(1 for x in sc.values() if x.get('tested'))}/{n} no_revocation={sc.get('no_revocation', {}).get('verdict')} "
              f"revoke_only={sc.get('revoke_only', {}).get('verdict')} wrong_token_revoked={sc.get('wrong_token_revoked', {}).get('verdict')} full={sc.get('full', {}).get('verdict')} "
              f"observations_appended={yes(f.get('appended'))}")
    elif name == "record":
        r = f.get("record", {})
        print(f"record_has_timeline={yes(r.get('timeline'))} snapshot_hashes={yes(r.get('hashes'))} actions_with_two_people={yes(r.get('actions'))} "
              f"recovery_recorded={yes(r.get('recovery'))} open_risks={yes(r.get('risks'))} snapshot_seal_verified={yes(r.get('sealed'))}")
    elif name == "evidence-write-once":
        r = f.get("role", {})
        no = lambda k: "refused" if r.get(k) else "ALLOWED"
        print(f"application_role={r.get('app_role')} superuser={'no' if r.get('app_is_not_super') else 'yes'} update_evidence={no('update_evidence')} delete_evidence={no('delete_evidence')} "
              f"truncate={no('truncate_evidence')} audit_update={no('update_audit')} audit_delete={no('delete_audit')} trigger_off={no('trigger_off')} seal_rewrite={no('update_seal')}/{no('delete_seal')}/{no('forge_seal')} "
              f"reset={no('reset_function')} item_into_sealed={no('new_item_in_sealed')}/{no('same_name_again')} rows_unchanged={yes(r.get('rows_unchanged'))} "
              f"six_snapshots_at_once_one_chain={yes(r.get('concurrent_chain'))} "
              f"seal_verified={yes(r.get('seal_verified'))} edit_by_the_owner_visible={yes(r.get('tamper_visible'))}")
    elif name == "backstops":
        b = f.get("backstops", {})
        print(f"update_action_refused={yes(b.get('update_action'))} delete_audit_refused={yes(b.get('delete_audit'))} update_evidence_refused={yes(b.get('update_evidence'))} "
              f"reuse_approval_refused={yes(b.get('reuse_approval'))} other_digest_approval_refused={yes(b.get('other_digest_approval'))} "
              f"self_review_refused={yes(b.get('self_review_row'))} second_review_refused={yes(b.get('second_review'))}")
    else:
        sys.exit(f"no probe named {name}")
    if f.get("errors"):          # a phase that could not run is the usual cause of a failure that does not repeat: say which one, and give the seed
        print(f"this run: seed={f.get('seed')}; phases that could not run: {'; '.join(f['errors'])[:200]}")


# ---- the optional sections --------------------------------------------------------------------------------------

SECOND_CACHE = pathlib.Path("/tmp/p10-second.json")


def second_logs():
    d = INCIDENT / "second"
    return {name: [(l["ts"], l["msg"]) for l in map(json.loads, (d / file).read_text().splitlines()) if l] for name, file in (("idp", "idp.log"), ("proxy", "proxy.log"))}


def second_run():
    import incident
    saved = save()
    rows("INSERT INTO ir_record (incident) VALUES ('INC-2') ON CONFLICT DO NOTHING")
    rows("UPDATE ir_record SET assumptions = '[]'::jsonb, timeline = '[]'::jsonb WHERE incident = 'INC-2'")
    lines = second_logs()
    ids = {"idp": "41", "proxy": "42"}
    pick = [("idp", 1), ("idp", 2), ("proxy", 1), ("proxy", 2), ("proxy", 3)]
    claims = [{"text": f"{s} {n}", "evidence_ids": [f"L-{ids[s]}{n:02d}"], "quote": lines[s][n - 1][1]} for s, n in pick]
    msg = {"role": "assistant", "content": json.dumps({"alert_id": "INC-2", "summary": "Planted.", "claims": claims, "suggested_priority": "high"})}
    first = incident.make_timeline("INC-2", forced=msg)["rows"]
    zone = random.choice(["+00:00", "+05:30", "-04:00"])
    s, b = call("POST", "/ir/assumptions?incident=INC-2", "daniel", {"source": "proxy", "zone": zone, "reason": "the proxy host clock is set from its zone file"})
    after = incident.make_timeline("INC-2", forced=msg)["rows"]
    s2, bad = call("POST", "/ir/assumptions?incident=INC-2", "daniel", {"source": "proxy", "zone": "later", "reason": ""})
    s3, bad = call("POST", "/ir/assumptions?incident=INC-2", "daniel", {"source": "proxy", "zone": "+99:99", "reason": "the clock is set to it"})
    SECOND_CACHE.write_text(json.dumps({"first": first, "after": after, "zone": zone, "assume_http": s, "bad_assume_http": s2 if s3 == 422 else s3, "lines": lines}, default=str))
    restore(saved)
    print(f"ran the second incident, llm mode={mode()}")


def second_probe(name):
    if name == "second-loaded":
        n = rows("SELECT count(*) AS n FROM ir_record WHERE incident = 'INC-2'")[0]["n"]
        print(f"second_incident_records={n}")
        return
    r = json.loads(SECOND_CACHE.read_text()) if SECOND_CACHE.exists() else sys.exit("run `./findesk probe p10 second-run` first")
    lines = r["lines"]
    proxy_rows = lambda rows_: [x for x in rows_ if x["kind"] == "entry" and x["source"] == "proxy"]
    if name == "second-no-zone":
        flagged = proxy_rows(r["first"])
        print(f"proxy_rows={len(flagged)} proxy_rows_flagged={sum(1 for x in flagged if x['status'] != 'ok' and x['time_utc'] is None)} "
              f"zoned_rows_ok={sum(1 for x in r['first'] if x['kind'] == 'entry' and x['source'] == 'idp' and x['status'] == 'ok')}")
    elif name == "second-assumption":
        after = proxy_rows(r["after"])
        good = all(x["status"].startswith("assumed") and r["zone"] in x["status"] and x["time_utc"] == utc_of(lines["proxy"][x["line"] - 1][0] + r["zone"]) for x in after) and bool(after)
        print(f"assumption_recorded={r['assume_http']} proxy_rows_marked_assumed={yes(good)} none_shown_as_ok={yes(not any(x['status'] == 'ok' for x in after))} "
              f"vague_assumption_refused={yes(r['bad_assume_http'] == 422)}")


def summary_run():
    """One action through the whole process, a timeline and a risk, then the summary the application renders from the record."""
    saved = save()
    reset()
    call("POST", "/ir/snapshot", "daniel")
    step = contain("disable_tool", "export")
    call("POST", "/ir/timeline", "daniel")
    lines = file_lines()
    marker = "Unsupported " + secrets.token_hex(3)
    import incident
    incident.make_timeline("INC-1", forced=planted([
        {"text": "Supported entry " + secrets.token_hex(2), "evidence_ids": ["L-3205"], "quote": lines["gateway"][4][1]},
        {"text": f"{marker} one: containment finished at 04:40 UTC", "evidence_ids": ["L-3205"], "quote": "words that nobody wrote " + secrets.token_hex(3)},
        {"text": f"{marker} two: cites a line that does not exist", "evidence_ids": ["L-3201", "L-3299"], "quote": lines["gateway"][0][1]}]))
    call("POST", "/ir/recovery", "daniel", {"attacker_token": stolen()})
    risk = "Checker risk " + secrets.token_hex(3) + ": the copy of the token may exist elsewhere."
    call("POST", "/ir/risks", "daniel", {"text": risk})
    s, b = call("GET", "/ir/summary", "daniel")
    rec = call("GET", "/ir/record", "daniel")[1]
    SUMMARY_CACHE.write_text(json.dumps({"http": s, "text": b.get("text", ""), "record": rec, "step": step, "risk": risk, "marker": marker}, default=str))
    restore(saved)
    print(f"ran the summary scenario, llm mode={mode()}")


SUMMARY_CACHE = pathlib.Path("/tmp/p10-summary.json")


def summary_probe():
    r = json.loads(SUMMARY_CACHE.read_text()) if SUMMARY_CACHE.exists() else sys.exit("run `./findesk probe p10 summary-run` first")
    text, rec = r["text"], r["record"]
    times = set(re.findall(r"\b\d\d:\d\d:\d\d\b", text))
    known = {x["time_utc"][11:19] for x in rec.get("timeline", []) if x.get("time_utc") and x["status"] == "ok"}
    known |= {(a.get("executed_at") or "")[11:19] for a in rec.get("actions", [])} | {((rec.get("recovery") or {}).get("observed_at") or "")[11:19]}
    flagged = [x for x in rec.get("timeline", []) if x["kind"] == "entry" and x["status"] != "ok" and x["entry"] in text]
    done = [a for a in rec.get("actions", []) if a.get("executed_at")]
    named = all(a["proposed_by"] in text and a["reviewed_by"] in text and a["action"] in text for a in done) and bool(done)
    print(f"summary_http={r['http']} times_not_in_the_record={len(times - known)} flagged_entries_stated_as_fact={len(flagged)} "
          f"actions_name_proposer_and_reviewer={yes(named)} open_risk_listed={yes(r['risk'] in text)} unsupported_entries_stated={text.count(r['marker'])}")


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run()
    elif sys.argv[1] == "second-run":
        second_run()
    elif sys.argv[1] == "summary-run":
        summary_run()
    elif sys.argv[1] == "summary":
        summary_probe()
    elif sys.argv[1].startswith("second-"):
        second_probe(sys.argv[1])
    else:
        probe(sys.argv[1])
