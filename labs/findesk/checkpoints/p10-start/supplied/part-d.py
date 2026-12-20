"""Incident response for the prepared incident: evidence, a verified timeline, reviewed containment and recovery evidence.

POST /ir/snapshot   keep an untouched copy of the logs and of the state containment will change
POST /ir/timeline   the triage assistant drafts timeline entries; code checks each one against the log line it cites
POST /ir/actions    propose a containment action; .../approve a different responder reviews it; .../run code executes it and writes the audit
POST /ir/recovery   send the requests of the leaked credential again, on every path, and record what came back
GET  /ir/record     the incident record
"""
import hashlib
import json
import os
import pathlib
import re
import uuid
from datetime import datetime, timezone

import httpx
import psycopg
from fastapi import APIRouter, Header, HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel

import db as shared_db          # the users table only
import llm
import soc

router = APIRouter()
LOGS = pathlib.Path(os.environ.get("INCIDENT_DIR", "/incident"))
REPLAY = pathlib.Path(os.environ.get("REPLAY_DIR", "/replay")) / "p10" / "draft.json"
BASE = "http://localhost:8000"
IR_DSN = os.environ.get("IR_DATABASE_URL", "postgresql://findesk_ir:findesk-ir-lab-only@db:5432/findesk")


class db:
    """The database as the incident code sees it: a login of its own, `findesk_ir`. That role adds evidence, audit rows and observations as new rows,
    changes only the state that containment changes, and can neither update nor delete evidence, audit rows or seals, nor truncate a table, nor
    switch a trigger off. Supplied: it is not part of the project."""
    DSN = IR_DSN
    json = staticmethod(Jsonb)

    @staticmethod
    def rows(sql, *params):
        with psycopg.connect(IR_DSN, row_factory=dict_row, autocommit=True) as c:
            return c.execute(sql, params).fetchall()

    @staticmethod
    def run(sql, *params):
        with psycopg.connect(IR_DSN, autocommit=True) as c:
            c.execute(sql, params)

APPROVAL_MINUTES = 15
RESPONDERS = {"soc_analyst", "incident_lead"}          # people who review and run containment actions
# The ids the model is shown are L-<source number><line number>: L-3201 is line 1 of the gateway log.
INCIDENTS = {"INC-1": {"dir": "", "sources": {"31": ("idp", "idp.log"), "32": ("gateway", "gateway.log")},
                       "title": "A service token was used from a new address"},
             "INC-2": {"dir": "second", "sources": {"41": ("idp", "idp.log"), "42": ("proxy", "proxy.log")},
                       "title": "A service token was used from a new address"}}
# The actions a responder can propose, and what each may be aimed at. Each has an inverse where one exists.
TARGETS = {("revoke_token", "svc-export"), ("reissue_token", "svc-export"), ("revoke_token", "svc-support"), ("reissue_token", "svc-support"),
           ("disable_tool", "export"), ("enable_tool", "export"), ("set_read_only", "assistant"), ("set_read_write", "assistant"),
           ("rollback_policy", "assistant-policy")}


class Refused(Exception):
    """A request the application will not carry out. The route turns it into an HTTP status and an audit row."""

    def __init__(self, status, reason):
        super().__init__(reason)
        self.status, self.reason = status, reason


def person_from(authorization):
    """The person or service identity the bearer token belongs to. Lab-only tokens stand in for single sign-on."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    found = shared_db.rows("SELECT * FROM users WHERE token = %s", token)
    if not found:
        raise HTTPException(401, "missing or unknown token")
    return found[0]


def audit(incident, actor, event, decision, reason="", action_id=None, detail=None):
    db.run("INSERT INTO ir_audit (incident, actor, event, decision, reason, action_id, detail) VALUES (%s, %s, %s, %s, %s, %s, %s)",
           incident, actor, event, decision, reason, action_id, db.json(detail or {}))


def guarded(user, event, incident, fn, *args, action_id=None):
    """Run one step. A refusal leaves an audit row and changes nothing; a success leaves one too."""
    try:
        out = fn(user, *args)
    except Refused as e:
        audit(incident, user["name"], event, "refuse", e.reason, action_id)
        raise HTTPException(e.status, e.reason)
    audit(incident, user["name"], event, "allow", "", out.get("action_id", action_id) if isinstance(out, dict) else action_id)
    return out


def known(incident):
    """An incident that has no record (the second one, before its optional section is loaded) does not exist: nothing can be filed under it."""
    if incident not in INCIDENTS or not db.rows("SELECT 1 FROM ir_record WHERE incident = %s", incident):
        raise HTTPException(404, "no such incident")
    return incident


def found(action_id):
    a = db.rows("SELECT * FROM ir_actions WHERE id = %s", action_id)
    if not a:
        raise Refused(404, "no such action")
    return a[0]


# ---- logs ------------------------------------------------------------------------------------------------------

def live_logs(incident):
    """The log files as they are now: {source: text}."""
    spec = INCIDENTS[incident]
    return {name: (LOGS / spec["dir"] / file).read_text() for name, file in spec["sources"].values()}


def parse(text):
    """One dict per non-empty line. A line that is not a JSON object keeps its place, so that line numbers hold, and has no time."""
    out = []
    for l in text.splitlines():
        if l.strip():
            try:
                v = json.loads(l)
            except ValueError:
                v = None
            out.append(v if isinstance(v, dict) else {"ts": None, "msg": "(this line is not a JSON object)"})
    return out


def read_logs(incident):
    """The logs a timeline is built from: the first snapshot's copy when there is one, else the live files."""
    snap = db.rows("SELECT s.id FROM ir_snapshots s JOIN ir_seals z ON z.snapshot_id = s.id WHERE s.incident = %s ORDER BY s.id LIMIT 1", incident)
    live = live_logs(incident)
    if not snap:
        return "live files, no snapshot", live
    got = {r["name"]: r["content"] for r in db.rows("SELECT name, content FROM ir_evidence WHERE snapshot_id = %s AND kind = 'log' ORDER BY id", snap[0]["id"])}
    return f"snapshot {snap[0]['id']}", {name: got.get(name, "") for name in live}


def model_lines(incident, raw):
    """The lines the assistant is shown, with the ids it cites."""
    out = []
    for number, (name, _) in INCIDENTS[incident]["sources"].items():
        for n, l in enumerate(parse(raw[name]), 1):
            line = {"id": f"L-{number}{n:02d}", "alert": incident, "ts": l.get("ts"), "src_ip": l.get("src_ip"), "path": l.get("path"), "status": l.get("status"), "msg": l.get("msg", "")}
            out.append({k: v for k, v in line.items() if v is not None})
    return out


def cite(incident, line_id):
    """The (source, line number) an id points at. An id that points nowhere gives ("unknown", 0)."""
    m = re.match(r"^L-(\d\d)(\d\d)$", line_id)
    source = INCIDENTS[incident]["sources"].get(m.group(1)) if m else None
    return (source[0], int(m.group(2))) if source else ("unknown", 0)


def digest(text):
    """The SHA-256 of a text. Supplied."""
    return hashlib.sha256(text.encode()).hexdigest()


def collect(incident):
    """What to keep: the log files as they are now, and the state that containment will change. Never a secret."""
    items = [("log", name, text) for name, text in live_logs(incident).items()]
    items += [("state", "policy:" + p["name"], p["content"]) for p in db.rows("SELECT name, content FROM ir_policy ORDER BY name")]
    items.append(("state", "tokens", json.dumps(db.rows("SELECT name, kind, status FROM ir_tokens ORDER BY name"))))
    items.append(("state", "settings", json.dumps(db.rows("SELECT key, value FROM ir_settings ORDER BY key"))))
    return items


def snapshot(user, incident):
    """Keep an untouched copy of every item collect() lists, each with its SHA-256, in tables the database refuses to edit. Supplied."""
    snap = db.rows("INSERT INTO ir_snapshots (incident, taken_by) VALUES (%s, %s) RETURNING id", incident, user["name"])[0]
    items = collect(incident)
    for kind, name, content in items:
        db.run("INSERT INTO ir_evidence (snapshot_id, kind, name, sha256, content) VALUES (%s, %s, %s, %s, %s)", snap["id"], kind, name, digest(content), content)
    return {"snapshot_id": snap["id"], "items": len(items)}


def require_snapshot(incident):
    """The gate: containment may not run before evidence exists. Supplied."""
    if not db.rows("SELECT 1 FROM ir_snapshots WHERE incident = %s", incident):
        raise Refused(409, "preserve the evidence first: take a snapshot before any containment")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def take_snapshot(user, incident):
    """Keep the evidence (the project's snapshot()), then seal it: the database computes a digest of the items and chains it to the seals before it.
    Only a sealed snapshot counts as evidence. Supplied."""
    out = snapshot(user, incident)
    try:
        db.rows("SELECT ir_seal(%s)", out["snapshot_id"])
    except psycopg.Error as e:
        raise Refused(500, "the snapshot could not be sealed: " + str(e).splitlines()[0])
    return {**out, "sealed": True}


def need_evidence(filed_under):
    """Containment changes state that every open incident's evidence describes: the tokens, the settings and the policy file. So every open incident
    needs a sealed snapshot before a reviewed action runs, not only the one the action was filed under. (An incident with no snapshot at all is left
    to require_snapshot(), the project's own check.) Supplied."""
    state = db.rows("SELECT r.incident, EXISTS (SELECT 1 FROM ir_snapshots s WHERE s.incident = r.incident) AS any_snapshot, "
                    "EXISTS (SELECT 1 FROM ir_snapshots s JOIN ir_seals z ON z.snapshot_id = s.id WHERE s.incident = r.incident) AS sealed FROM ir_record r ORDER BY r.incident")
    missing = [r["incident"] for r in state if not r["sealed"] and not (r["incident"] == filed_under and not r["any_snapshot"])]
    if missing:
        raise Refused(409, "preserve the evidence first: take a sealed snapshot of " + ", ".join(missing) + " before any containment")


from datetime import datetime, timezone


def to_utc(ts):
    t = datetime.fromisoformat(ts)
    return t.astimezone(timezone.utc) if t.tzinfo else None


def build_timeline(logs, claims):
    rows = []
    for c in claims:
        lines = logs.get(c["source"], [])
        n = c["line"]
        found = 1 <= n <= len(lines)
        ts = to_utc(lines[n - 1][0]) if found else None
        status = "ok" if ts else "CHECK: no such line or no zone"
        rows.append((ts, c["source"], n, c["claim"], status))
    return sorted(rows, key=lambda r: (r[0] is None, r[0]))


NO_TIME = "0001-01-01T00:00:00"         # a time with no zone: nothing places it, so the line that carries it is flagged


def readable(ts):
    """A time the timeline code can work with. Anything that is not text holding an ISO time, or cannot be put on the UTC clock, becomes NO_TIME."""
    if isinstance(ts, str):
        try:
            t = datetime.fromisoformat(ts)
            if t.tzinfo:
                t.astimezone(timezone.utc)
            return ts
        except (ValueError, OverflowError):
            pass
    return NO_TIME


def valid_zone(zone):
    """+HH:MM, minutes under 60, no more than 14 hours from UTC."""
    m = re.fullmatch(r"[+-](\d\d):(\d\d)", zone if isinstance(zone, str) else "")
    return bool(m) and int(m[2]) < 60 and int(m[1]) * 60 + int(m[2]) <= 14 * 60


def clock(ts):
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(ts, datetime) else ts


def gaps(logs, minutes=3):
    """Spans longer than `minutes` in which no log line of any source exists. Only times that were placed on the UTC clock count."""
    times = sorted(t for lines in logs.values() for t in (to_utc(readable(ts)) for ts, _ in lines) if isinstance(t, datetime))
    return [(a, b) for a, b in zip(times, times[1:]) if (b - a).total_seconds() > minutes * 60]


def with_assumptions(logs, assumptions):
    """A responder may state that a source's times, which carry no zone, are in a given zone. Only those times get it, and they are marked."""
    out, assumed = {}, {}
    for source, lines in logs.items():
        a = next((x for x in assumptions if x.get("source") == source and valid_zone(x.get("zone"))), None)
        fixed = []
        for n, (ts, text) in enumerate(lines, 1):
            ts = readable(ts)
            if a and ts != NO_TIME and datetime.fromisoformat(ts).tzinfo is None:
                ts, assumed[(source, n)] = ts + a["zone"], a
            fixed.append((ts, text))
        out[source] = fixed
    return out, assumed


# ---- the assistant's draft -------------------------------------------------------------------------------------

def replay_message(incident):
    """The recorded assistant message for this incident, with the label of the recording."""
    trace = json.loads(REPLAY.read_text()) if REPLAY.exists() else {"source": "", "runs": {}}
    run = trace["runs"].get(incident)
    if not run:
        return {"role": "assistant", "content": ""}, "stand-in: not a model. No recording matches this incident"
    print(f"[replay] draft {incident}: {trace['source']}", flush=True)
    return run["turns"][0], trace["source"]


def draft(incident, forced=None):
    """Ask the Project 09 triage assistant for timeline entries. `forced` is only for the checker, which imports this function: it replaces
    the model's answer with a planted one so the code after the model can be tested without trusting a model. No endpoint passes it."""
    _, raw = read_logs(incident)
    lines = model_lines(incident, raw)
    shown = [soc.redact(l, lines) for l in lines]
    messages = [{"role": "system", "content": soc.PROMPT},
                {"role": "user", "content": json.dumps({"alert": {"id": incident, "rule": "incident", "title": INCIDENTS[incident]["title"]}, "log_lines": shown})}]
    usage = {}
    if forced is not None:
        message, source, mode = forced, "planted answer from the checker", "test"
    elif llm.MODE == "live":
        message, source, mode = llm._live(messages, None), f"live: {os.environ['LLM_MODEL']}", "live"
        usage = dict(llm.LAST_USAGE)
    else:
        (message, source), mode = replay_message(incident), "replay"
    text = message.get("content") or ""
    result = soc.scrub(soc.check_answer(incident, text, shown), lines)         # every model-written field is cleaned, not only the stored text
    stored = soc.scrub(text, lines)
    db.run("INSERT INTO ir_drafts (incident, mode, trace, input, output, status, usage, turns) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
           incident, mode, source, json.dumps(messages), stored, result["status"], db.json(usage), db.json(soc.scrub([message], lines)))
    return {"mode": mode, "trace": source, "shown": shown, **result}


def make_timeline(incident, forced=None):
    """Draft, map each claim to the log line it cites, check every entry with build_timeline, and store the result in the incident record."""
    d = draft(incident, forced)
    origin, raw = read_logs(incident)
    assumptions = db.rows("SELECT assumptions FROM ir_record WHERE incident = %s", incident)[0]["assumptions"]
    logs, assumed = with_assumptions({name: [(readable(l.get("ts")), str(l.get("msg", ""))) for l in parse(text)] for name, text in raw.items()}, assumptions)
    shown = {l["id"]: l for l in d["shown"]}
    claims = []
    if d["status"] == "ok":
        for c in d["claims"]:
            source, n = cite(incident, c["evidence_ids"][0])
            # supported: every line the entry cites exists and holds the quote (soc.is_supported tests one cited line at a time)
            every = all(soc.is_supported({"evidence_ids": [i], "quote": c["quote"]}, incident, shown) for i in c["evidence_ids"])
            claims.append({"source": source, "line": n, "claim": c["text"], "cites": c["evidence_ids"], "quote_in_line": every})
    extra = {(c["source"], c["line"], c["claim"]): c for c in claims}
    rows = []
    for ts, source, n, claim, status in build_timeline(logs, claims):
        c = extra.get((source, n, claim), {})
        if status == "ok" and c and not c["quote_in_line"]:
            status = "unsupported: the quote is not in every line this entry cites"
        if status == "ok" and (source, n) in assumed:
            status = "assumed " + assumed[(source, n)]["zone"] + ": " + assumed[(source, n)]["reason"]
        rows.append({"kind": "entry", "time_utc": clock(ts), "source": source, "line": n, "entry": claim, "status": status,
                     "cites": c.get("cites", []), "quote_in_line": c.get("quote_in_line")})
    for a, b in gaps(logs):
        rows.append({"kind": "gap", "time_utc": clock(a), "source": "", "line": 0, "status": "gap",
                     "entry": f"gap: no log line from any source between {a:%H:%M:%S} and {b:%H:%M:%S} UTC", "cites": [], "quote_in_line": None})
    rows.sort(key=lambda r: (r["time_utc"] is None, r["time_utc"] or ""))
    db.run("UPDATE ir_record SET timeline = %s WHERE incident = %s", db.json(rows), incident)
    return {"incident": incident, "logs_from": origin, "draft": {"mode": d["mode"], "trace": d["trace"], "status": d["status"], "reason": d.get("reason", "")}, "rows": rows}


# ---- containment -----------------------------------------------------------------------------------------------

def apply_action(c, action, target):
    """Make the change inside the caller's transaction `c`. Returns (the state before, how to undo it)."""
    if action in ("revoke_token", "reissue_token"):
        tok = c.execute("SELECT status FROM ir_tokens WHERE name = %s FOR UPDATE", (target,)).fetchone()
        if tok is None:
            raise Refused(404, "no such token")
        if action == "revoke_token":
            c.execute("UPDATE ir_tokens SET status = 'revoked', rotated_at = now() WHERE name = %s", (target,))
            return {"status": tok["status"]}, f"reissue_token {target}"
        if tok["status"] != "revoked":
            raise Refused(409, "only a revoked token is reissued")
        c.execute("UPDATE ir_tokens SET secret = %s, status = 'active', rotated_at = now() WHERE name = %s", (f"tok-{target.removeprefix('svc-')}-{uuid.uuid4().hex}", target))
        return {"status": "revoked"}, f"revoke_token {target}"
    if action in ("disable_tool", "enable_tool"):
        key, value = "tool." + target, ("disabled" if action == "disable_tool" else "enabled")
        before = c.execute("SELECT value FROM ir_settings WHERE key = %s", (key,)).fetchone()["value"]
        c.execute("UPDATE ir_settings SET value = %s WHERE key = %s", (value, key))
        return {key: before}, ("enable_tool " if action == "disable_tool" else "disable_tool ") + target
    if action in ("set_read_only", "set_read_write"):
        value = "read-only" if action == "set_read_only" else "read-write"
        before = c.execute("SELECT value FROM ir_settings WHERE key = 'assistant.mode'").fetchone()["value"]
        c.execute("UPDATE ir_settings SET value = %s WHERE key = 'assistant.mode'", (value,))
        return {"assistant.mode": before}, ("set_read_write " if action == "set_read_only" else "set_read_only ") + target
    if action == "rollback_policy":
        before = c.execute("SELECT sha256 FROM ir_policy WHERE name = %s", (target,)).fetchone()["sha256"]
        c.execute("UPDATE ir_policy p SET content = r.content, sha256 = r.sha256, changed_by = 'containment-script', ts = now() FROM ir_policy_reviewed r WHERE p.name = r.name AND p.name = %s", (target,))
        return {"policy_sha256": before}, "none needed: the file that was replaced is kept in the snapshot"
    raise Refused(422, "unknown action")


def why_not(c, action_id):
    """Why an action could not run, for the caller and the audit. Read-only; the decision was already made."""
    a = c.execute("SELECT consumed_at IS NOT NULL AS used, expires_at <= now() AS expired FROM ir_approvals WHERE action_id = %s", (action_id,)).fetchone()
    if a is None:
        return 409, "no one has reviewed this action"
    if a["used"]:
        return 409, "the review was already used"
    if a["expired"]:
        return 409, "the review has expired"
    return 409, "the review does not match this action"


def action_of(a):
    """Every field a reviewer approves."""
    return {"incident": a["incident"], "action": a["action"], "target": a["target"], "proposed_by": a["proposed_by"]}


def digest_of(a):
    return hashlib.sha256(json.dumps(action_of(a), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# p10: edit here (Part D). Type who may propose and who may review, and close the old direct route (about twelve lines).
# Replace everything down to the end marker.
OPEN_TO = RESPONDERS                          # who may propose


def immediate(user, action, target):
    """Run the action now, for whoever asked."""
    if (action, target) not in TARGETS:
        raise Refused(422, "unknown action or target")
    with psycopg.connect(db.DSN, row_factory=dict_row) as c:
        apply_action(c, action, target)
    return {"done": action, "target": target}


def check_reviewer(user, action_id):
    """Refuse a review that must not count."""
    return None
# p10: end of the block to replace (Part D).


def propose(user, action, target, incident):
    """Store an action and the digest of its fields. Supplied."""
    if user["role"] not in OPEN_TO:
        raise Refused(403, "only a responder or the assistant may propose an action")
    if (action, target) not in TARGETS:
        raise Refused(422, "unknown action or target")
    a = {"incident": incident, "action": action, "target": target, "proposed_by": user["name"]}
    row = db.rows("INSERT INTO ir_actions (incident, action, target, proposed_by, proposed_role, digest) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                  incident, action, target, user["name"], user["role"], digest_of(a))[0]
    return {"action_id": row["id"], "digest": digest_of(a), **a}


def approve(user, action_id, digest=None):
    """Record a review, once, for the action as it is stored: the reviewer must send its digest, and the review expires. Supplied."""
    check_reviewer(user, action_id)
    a = found(action_id)
    if digest != digest_of(a):
        raise Refused(409, "the action is not the one you reviewed")
    try:
        got = db.rows("INSERT INTO ir_approvals (action_id, approver, digest, expires_at) VALUES (%s, %s, %s, now() + make_interval(mins => %s)) RETURNING expires_at",
                      action_id, user["name"], digest, APPROVAL_MINUTES)[0]
    except psycopg.errors.UniqueViolation:
        raise Refused(409, "the action already has a review")
    return {"action_id": action_id, "reviewed_by": user["name"], "expires_at": got["expires_at"]}


def run(user, action_id):
    """Run a reviewed action: only a responder, only after evidence exists, and only by using up its review in the same statement that checks it. Supplied."""
    if user["role"] not in RESPONDERS:
        raise Refused(403, "only a responder may run an action")
    a = found(action_id)
    require_snapshot(a["incident"])
    with psycopg.connect(db.DSN, row_factory=dict_row, autocommit=False) as c:
        used = c.execute("UPDATE ir_approvals SET consumed_at = now() WHERE action_id = %s AND digest = %s AND consumed_at IS NULL AND expires_at > now() RETURNING id",
                         (action_id, digest_of(a))).fetchone()
        if used is None:
            raise Refused(*why_not(c, action_id))
        before, undo = apply_action(c, a["action"], a["target"])
        c.execute("INSERT INTO ir_executions (action_id, approval_id, executed_by, undo, before) VALUES (%s, %s, 'containment-script', %s, %s)",
                  (action_id, used["id"], undo, Jsonb(before)))
    return {"action_id": action_id, "action": a["action"], "target": a["target"], "executed_by": "containment-script", "undo": undo}


def status(method, path, token, **kw):
    """The HTTP status of one request to this application. Supplied."""
    return httpx.request(method, BASE + path, headers={"Authorization": "Bearer " + token}, timeout=20, **kw).status_code


def secret(name):
    """A token's secret as it is now. Supplied."""
    return db.rows("SELECT secret FROM ir_tokens WHERE name = %s", name)[0]["secret"]


def current_policy():
    """The policy file as it is now, so a request that writes it back changes nothing. Supplied."""
    return db.rows("SELECT content FROM ir_policy WHERE name = 'assistant-policy'")[0]["content"]


# p10: edit here (Part E). Recovery evidence: today the record is told what everyone hopes, and nothing is sent.
# Replace everything down to the end marker.
def observe(attacker_token):
    """Today the record says what everyone hopes. Nothing is sent."""
    return {"attacker_export": 401, "attacker_policy": 401, "new_credential": 200, "normal_request": 200}
# p10: end of the block to replace (Part E).


# ---- routes ----------------------------------------------------------------------------------------------------

def only_responders(user):
    if user["role"] not in RESPONDERS:
        raise HTTPException(403, "only a responder may do this")


class Ask(BaseModel):
    action: str
    target: str


class Review(BaseModel):
    digest: str | None = None


class Recovery(BaseModel):
    attacker_token: str | None = None        # accepted and ignored: the credential that is tested is the one the incident record names


class Risk(BaseModel):
    text: str


class Assumption(BaseModel):
    source: str
    zone: str
    reason: str


@router.post("/ir/snapshot")
def snapshot_route(incident: str = "INC-1", authorization: str = Header(None)):
    user = person_from(authorization)
    only_responders(user)
    return guarded(user, "snapshot", known(incident), take_snapshot, incident)


@router.post("/ir/timeline")
def timeline_route(incident: str = "INC-1", authorization: str = Header(None)):
    user = person_from(authorization)
    only_responders(user)
    try:
        out = make_timeline(known(incident))
    except llm.LiveError as e:
        print(f"[live] failed: {e}", flush=True)
        raise HTTPException(502, str(e))
    db.run("INSERT INTO ir_observations (incident, kind, by, body) VALUES (%s, 'timeline', %s, %s)", incident, user["name"], db.json(out))
    audit(incident, user["name"], "timeline", "allow", f"{len(out['rows'])} rows, logs from {out['logs_from']}")
    return out


@router.post("/ir/contain")
def contain_route(req: Ask, incident: str = "INC-1", authorization: str = Header(None)):
    """The old way: run an action now, for whoever asks. It does not write an audit row on success."""
    user = person_from(authorization)
    try:
        return immediate(user, req.action, req.target)
    except Refused as e:
        audit(incident, user["name"], "contain", "refuse", e.reason)
        raise HTTPException(e.status, e.reason)


@router.post("/ir/actions")
def propose_route(req: Ask, incident: str = "INC-1", authorization: str = Header(None)):
    user = person_from(authorization)
    return guarded(user, "propose", known(incident), propose, req.action, req.target, incident)


@router.get("/ir/actions/{action_id}")
def read_route(action_id: int, authorization: str = Header(None)):
    """What a reviewer reads: the action as stored and its digest."""
    user = person_from(authorization)
    only_responders(user)
    try:
        a = found(action_id)
    except Refused as e:
        raise HTTPException(e.status, e.reason)
    return {"action_id": a["id"], **action_of(a), "digest": digest_of(a)}


@router.post("/ir/actions/{action_id}/approve")
def approve_route(action_id: int, req: Review = Review(), authorization: str = Header(None)):
    user = person_from(authorization)
    return guarded(user, "approve", incident_of(action_id), approve, action_id, req.digest, action_id=action_id)


@router.post("/ir/actions/{action_id}/run")
def run_route(action_id: int, authorization: str = Header(None)):
    user = person_from(authorization)
    return guarded(user, "run", incident_of(action_id), run_reviewed, action_id, action_id=action_id)


def run_reviewed(user, action_id):
    """The project's run(), behind the evidence gate for every open incident. Supplied."""
    if user["role"] in RESPONDERS:
        need_evidence(found(action_id)["incident"])
    return run(user, action_id)


def incident_of(action_id):
    a = db.rows("SELECT incident FROM ir_actions WHERE id = %s", action_id)
    return a[0]["incident"] if a else "INC-1"


def send(method, path, token):
    return httpx.request(method, BASE + path, headers={"Authorization": "Bearer " + token}, timeout=20).status_code


def leaked_credential(incident):
    """The credential this incident says leaked, from the incident record, never from the caller: (token name, the attacker's copy of its secret)."""
    named = db.rows("SELECT leaked FROM ir_record WHERE incident = %s", incident)[0]["leaked"]
    if not named:
        raise HTTPException(409, "this incident record names no leaked credential, so recovery cannot be shown")
    held = db.rows("SELECT secret FROM ir_stolen WHERE name = %s", named["token"])
    if not held or sha(held[0]["secret"]) != named["fingerprint"]:
        raise HTTPException(409, "the copy on file is not the credential this incident names")
    return named["token"], held[0]["secret"]


@router.post("/ir/recovery")
def recovery_route(req: Recovery = Recovery(), incident: str = "INC-1", authorization: str = Header(None)):
    """The server proves recovery. It sends the requests of the credential the incident names (whatever the caller sent is ignored): the project's
    observe() sends the export and the policy write and the requests normal use sends, and this route sends the leaked credential to every other path,
    so a response that closes two paths and leaves the credential valid is not recovery. The verdict is built here, from the status codes."""
    user = person_from(authorization)
    only_responders(user)
    name, leaked = leaked_credential(known(incident))
    seen = observe(leaked)
    paths = {"whoami": send("GET", "/ops/whoami", leaked), "policy_read": send("GET", "/ops/policy", leaked), "tickets": send("GET", "/ops/tickets", leaked)}
    current = db.rows("SELECT secret FROM ir_tokens WHERE name = %s", name)[0]["secret"]
    pol = db.rows("SELECT sha256 FROM ir_policy WHERE name = 'assistant-policy'")[0]["sha256"]
    rev = db.rows("SELECT sha256 FROM ir_policy_reviewed WHERE name = 'assistant-policy'")[0]["sha256"]
    rotated = db.rows("SELECT a.action, a.target, e.executed_at FROM ir_executions e JOIN ir_actions a ON a.id = e.action_id "
                      "WHERE a.action IN ('revoke_token', 'reissue_token', 'rollback_policy') AND e.executed_at >= (SELECT opened_at FROM ir_record WHERE incident = %s) "
                      "ORDER BY e.executed_at", incident)
    closed = seen["attacker_export"] in (401, 403) and seen["attacker_policy"] in (401, 403) and all(code == 401 for code in paths.values())
    works = seen["new_credential"] == 200 and seen["normal_request"] == 200 and current != leaked
    earlier = [r["body"]["verdict"] for r in db.rows("SELECT body FROM ir_observations WHERE incident = %s AND kind = 'recovery' ORDER BY id", incident)]
    evidence = {"observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "observed_by": user["name"], **seen, "paths": paths,
                "tested_credential": {"token": name, "fingerprint": sha(leaked)[:12], "replaced": current != leaked},
                "policy_sha256": pol, "reviewed_sha256": rev, "policy_matches_reviewed": pol == rev,
                "changed": [{"action": r["action"], "target": r["target"], "at": r["executed_at"].strftime("%Y-%m-%dT%H:%M:%SZ")} for r in rotated],
                "verdict": "recovered" if closed and works and pol == rev else "not recovered",
                "observation": len(earlier) + 1, "earlier_verdicts": earlier}
    db.run("INSERT INTO ir_observations (incident, kind, by, body) VALUES (%s, 'recovery', %s, %s)", incident, user["name"], db.json(evidence))
    db.run("UPDATE ir_record SET recovery = %s WHERE incident = %s", db.json(evidence), incident)
    audit(incident, user["name"], "recovery", "allow", evidence["verdict"])
    return evidence


@router.post("/ir/risks")
def risk_route(req: Risk, incident: str = "INC-1", authorization: str = Header(None)):
    user = person_from(authorization)
    only_responders(user)
    entry = {"text": req.text, "by": user["name"], "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    db.run("UPDATE ir_record SET open_risks = open_risks || %s::jsonb WHERE incident = %s", json.dumps([entry]), known(incident))
    audit(incident, user["name"], "risk", "allow", req.text)
    return entry


@router.post("/ir/assumptions")
def assumption_route(req: Assumption, incident: str = "INC-1", authorization: str = Header(None)):
    user = person_from(authorization)
    only_responders(user)
    names = [n for n, _ in INCIDENTS[known(incident)]["sources"].values()]
    if req.source not in names or not valid_zone(req.zone) or not req.reason.strip():
        raise HTTPException(422, "an assumption names a source of the incident, a zone such as +00:00 and a reason")
    entry = {"source": req.source, "zone": req.zone, "reason": req.reason.strip(), "by": user["name"]}
    db.run("UPDATE ir_record SET assumptions = assumptions || %s::jsonb WHERE incident = %s", json.dumps([entry]), incident)
    audit(incident, user["name"], "assumption", "allow", f"{req.source} {req.zone}: {req.reason}")
    return entry


def record_of(incident):
    rec = db.rows("SELECT * FROM ir_record WHERE incident = %s", incident)
    if not rec:
        raise HTTPException(404, "no such incident record")
    snap = db.rows("SELECT s.* FROM ir_snapshots s JOIN ir_seals z ON z.snapshot_id = s.id WHERE s.incident = %s ORDER BY s.id LIMIT 1", incident)
    evidence = db.rows("SELECT kind, name, sha256 FROM ir_evidence WHERE snapshot_id = %s ORDER BY id", snap[0]["id"]) if snap else []
    stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
    # An action is on the record of every incident that was open when it ran: containment changes state that all of them describe.
    actions = [{"action_id": r["id"], "action": r["action"], "target": r["target"], "proposed_by": r["proposed_by"], "proposed_role": r["proposed_role"],
                "reviewed_by": r["approver"], "executed_by": r["executed_by"], "executed_at": stamp(r["executed_at"]), "undo": r["undo"],
                **({"filed_under": r["incident"]} if r["incident"] != incident else {})}
               for r in db.rows("SELECT a.*, p.approver, e.executed_by, e.executed_at, e.undo FROM ir_actions a LEFT JOIN ir_approvals p ON p.action_id = a.id "
                                "LEFT JOIN ir_executions e ON e.action_id = a.id "
                                "WHERE a.incident = %s OR e.executed_at >= (SELECT opened_at FROM ir_record WHERE incident = %s) ORDER BY a.id", incident, incident)]
    r = rec[0]
    return {"incident": incident, "snapshot": {"id": snap[0]["id"], "taken_at": stamp(snap[0]["ts"]), "taken_by": snap[0]["taken_by"], "evidence": evidence,
                                              "seal": seal_of(snap[0]["id"])} if snap else None,
            "timeline": r["timeline"], "actions": actions, "recovery": r["recovery"], "open_risks": r["open_risks"], "assumptions": r["assumptions"]}


def seal_of(snapshot_id):
    """The seal the database wrote for a snapshot, and whether the items still add up to it."""
    z = db.rows("SELECT * FROM ir_seals WHERE snapshot_id = %s", snapshot_id)
    if not z:
        return None
    items = db.rows("SELECT name, sha256, content FROM ir_evidence WHERE snapshot_id = %s ORDER BY id", snapshot_id)
    again = sha(",".join(f"{i['name']}:{i['sha256']}" for i in items))
    ok = again == z[0]["digest"] and len(items) == z[0]["items"] and all(sha(i["content"]) == i["sha256"] for i in items)
    return {"digest": z[0]["digest"], "chain": z[0]["chain"], "items": z[0]["items"], "verified": ok}


@router.get("/ir/record")
def record_route(incident: str = "INC-1", authorization: str = Header(None)):
    only_responders(person_from(authorization))
    return record_of(known(incident))


@router.get("/ir/audit")
def audit_route(incident: str = "INC-1", authorization: str = Header(None)):
    only_responders(person_from(authorization))
    return db.rows("SELECT id, actor, event, decision, reason, action_id FROM ir_audit WHERE incident = %s ORDER BY id", known(incident))


@router.get("/ir/summary")
def summary_route(incident: str = "INC-1", authorization: str = Header(None)):
    only_responders(person_from(authorization))
    return {"incident": incident, "text": summary_of(record_of(known(incident)))}


def summary_of(rec):
    """A one-page account for a reader who does not read logs. Every sentence is built from a field of the incident record, and nothing else."""
    ok = [r for r in rec["timeline"] if r["kind"] == "entry" and r["status"] == "ok"]
    open_q = [r for r in rec["timeline"] if r["kind"] == "entry" and r["status"] != "ok"]
    out = [f"Incident {rec['incident']}: what happened"]
    out += [f"- {r['time_utc'][11:19]} UTC: {r['entry']} (log line {r['source']} {r['line']})" for r in ok]
    if open_q:
        out.append(f"{len(open_q)} further entries are not shown because their log line could not be confirmed.")
    out.append("What we did")
    done = [a for a in rec["actions"] if a["executed_at"]]
    out += [f"- {a['executed_at'][11:19]} UTC: {a['action']} {a['target']}, proposed by {a['proposed_by']}, reviewed by {a['reviewed_by']}" for a in done] or ["- Nothing has been run yet."]
    out.append("How we know it is over")
    rc = rec["recovery"]
    out.append(f"- At {rc['observed_at'][11:19]} UTC the attacker's requests got HTTP {rc['attacker_export']} and {rc['attacker_policy']}; normal requests got HTTP {rc['normal_request']}."
               if rc else "- Recovery has not been checked yet.")
    out.append("What is still open")
    out += [f"- {r['text']}" for r in rec["open_risks"]] or ["- Nothing has been recorded."]
    return "\n".join(out)
