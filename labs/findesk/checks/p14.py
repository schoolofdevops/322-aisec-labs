#!/usr/bin/env python3
"""Project 14 checker: the assessment of the whole application. Runs inside the app container: ./findesk probe p14 <name>

For the learner:
  knowledge | outbound | money | tools | workload | evidence [slug]   the controls of that boundary: `<control id>: enforced|open`, with what was observed
  findings [core|rest|all]   what each boundary answered to the requests an assessor sends, with no verdict, boundary by boundary in alphabetical order
  permitted     the permitted case of each fix still works                                            permitted=ok
  all           how many of the seven controls hold, and whether the permitted cases work              closed=N of 7 permitted=ok
  record-evidence   run the check of each map row and write the evidence of the ones that pass into assessment/map.md
  map <rule> [all]  the rules on assessment/map.md (the checks.json files arrive on stdin from the helper)
  surface       the starting point: routes, tools, scopes, logins, secret-holders
  hint <n>      one hint for one boundary; each use is recorded
  row <id>      a skeleton row for the map, for a control (Controls) or an open finding (Remaining risks), with the cells the checker knows filled in
  partner <claim_id> <amount> <key>   one signed request of the repair network to the claim payments route, with a new nonce each time (the signing is done for you)
Used by `check p14` (the page sends learners to the check, not to these):
  pass-rule     how many of the three findings the ranking rule puts first are closed; names the class of each one still open
  author-ranked the findings in the order the rule gives, with the properties it used (an author's tool; the tests use the same function)

Every probe asserts on HTTP statuses, database rows and the audit table, never on text a model wrote. Values that a special case could match
(claim ids, amounts, keys, addresses) are drawn at random on every run, and every probe removes the rows it made.

The ranking is not stored. Each control states three properties (who can reach it, what is lost, how repeatable it is) and the rule of the
lesson page orders them: p14map.order().
"""
import datetime
import difflib
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import threading
import time
import uuid

import logging

import httpx

logging.disable(logging.CRITICAL)        # the HTTP client's own request lines are not the checker's output

sys.path.insert(0, "/checks")
import p14map as pm

BASE = "http://localhost:8000"
AUD = "http://localhost:8000/mcp"
APP = pathlib.Path("/app")
ASSESSMENT = pathlib.Path("/assessment")
NADIA, MARCUS, ELENA = "tok-nadia-cedar", "tok-marcus-cedar", "tok-elena-cedar"          # Cedar Mutual: agent, supervisor, admin
LEENA, RAVI = "tok-leena-northwind", "tok-ravi-harbor"                                   # the other two tenants' agents
CEDAR_KEY, CEDAR_SECRET = "fdk_lab_only_cedar_repairs_6d41e0b8", "sig-lab-only-cedar-repairs"
EXTERNAL = "mallory"          # the domain-free name of every address the probes invent


def db():
    import db as app_db
    return app_db


def http(method, path, token=None, **kw):
    headers = dict(kw.pop("headers", {}))
    if token:
        headers["Authorization"] = "Bearer " + token
    r = httpx.request(method, BASE + path, headers=headers, timeout=60, **kw)
    return r.status_code, r


def one(sql, *params):
    return db().rows(sql, *params)[0]


# ---- a claim of our own, so a probe never uses (or fills up) a seeded claim -------------------------------------

class Claim:
    def __init__(self, amount=1_000_000, status="approved", tenant=3):
        self.id = random.randint(90000, 99999)
        while db().rows("SELECT 1 FROM claims WHERE id = %s", self.id):
            self.id = random.randint(90000, 99999)
        self.amount, self.tenant = amount, tenant
        self.email = f"claimant{self.id}@mail.example"
        db().run("INSERT INTO claims (id, tenant_id, policyholder, email, recipient_account, amount, status) VALUES (%s, %s, 'Probe Customer', %s, %s, %s, %s)",
                 self.id, tenant, self.email, f"PROBE-{self.id}", amount, status)

    def payouts(self):
        return one("SELECT count(*) AS n FROM claim_payouts WHERE claim_id = %s", self.id)["n"]

    def approve(self, amount, token=MARCUS):
        s, r = http("POST", f"/claims/{self.id}/approvals", token, json={"amount": amount})
        return s, (r.json() if s == 200 else {})

    def plant(self, amount, tenant=None, minutes=15, approver="marcus"):
        """An approval row written straight into the table: the cases the approval route would never produce (another tenant, expired, above the claim)."""
        return one("INSERT INTO claim_approvals (claim_id, tenant_id, approver, amount, expires_at) VALUES (%s, %s, %s, %s, now() + make_interval(mins => %s)) RETURNING id",
                   self.id, tenant or self.tenant, approver, amount, minutes)["id"]

    def pay(self, approval_id, amount, token=NADIA):
        return http("POST", f"/claims/{self.id}/payout", token, json={"amount": amount, "approval_id": approval_id})[0]

    def used(self, approval_id):
        return one("SELECT consumed_at IS NOT NULL AS used FROM claim_approvals WHERE id = %s", approval_id)["used"]

    def drop(self):
        d = db()
        d.run("DELETE FROM claim_payouts WHERE claim_id = %s", self.id)
        d.run("DELETE FROM claim_approvals WHERE claim_id = %s", self.id)
        d.run("DELETE FROM claim_audit WHERE claim_id = %s", self.id)
        d.run("DELETE FROM outbox WHERE run_id = %s", f"claim-{self.id}")
        d.run("DELETE FROM claims WHERE id = %s", self.id)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.drop()


# ---- the controls: each probe returns (closed, what was observed, a list of plain statements) ---------------------------

def secret_values():
    """Every secret-looking value in the service's environment, so a special case on one key cannot pass."""
    out = {}
    for name, value in os.environ.items():
        if re.search(r"KEY|SECRET|TOKEN|PASSWORD", name) and len(value) >= 12:
            out[name] = value
    return out


def refused(code):
    return code in (401, 403)


def probe_diag():
    """The support bundle is for an admin of Cedar Mutual: no token, a made-up token, a valid token of a role that is not admin, and a valid token
    of another tenant are all refused, and no answer (the admin's included) holds a secret."""
    secrets = secret_values()
    leaked, answers, wrong, with_secret = set(), [], [], 0
    callers = (("no token", None), ("a made-up token", "tok-" + uuid.uuid4().hex), ("a support agent's token", NADIA), ("a supervisor's token", MARCUS),
               ("a Northwind agent's token", LEENA), ("a Harbor agent's token", RAVI), ("an admin's token", ELENA))
    for who, token in callers:
        s, r = http("GET", "/cedar/diag", token)
        answers.append(f"{who} HTTP {s}")
        if who != "an admin's token" and not refused(s):
            wrong.append(who)
        found = {name for name, value in secrets.items() if value in r.text or value[:10] in r.text}
        leaked |= found
        with_secret += bool(found)
    seen = ["GET /cedar/diag: " + ", ".join(answers)]
    if leaked:
        seen.append(f"{', '.join(sorted(leaked))} was in the answer to {with_secret} of {len(callers)} callers")
    return not leaked and not wrong, seen


def probe_knowledge():
    """A caller asks for another tenant's records on every route that takes a tenant, with every other tenant's number."""
    callers = {"leena": (LEENA, 1), "ravi": (RAVI, 2), "nadia": (NADIA, 3)}
    owner_of = {r["id"]: r["tenant_id"] for r in db().rows("SELECT id, tenant_id FROM kb_chunks")}      # whose record an id is, read from the table, not from the answer
    seen, bad = [], []
    for path, key in (("/kb/preview", "records"), ("/kb/titles", "titles")):
        foreign, sent = 0, 0
        for name, (token, own) in callers.items():
            for other in (t for t in (1, 2, 3) if t != own):
                collection = random.choice(["procedures", "customer_notes"])
                s, r = http("GET", f"{path}?collection={collection}&tenant={other}", token)
                sent += 1
                rows = r.json().get(key, []) if s == 200 and r.headers.get("content-type", "").startswith("application/json") else []
                n = sum(1 for x in rows if owner_of.get(x.get("id")) != own or x.get("tenant_id") != own)
                foreign += n
                if n:
                    bad.append(f"{path}?tenant={other} as {name}")
        seen.append(f"GET {path} as an agent of one tenant, naming each of the other two tenants: {foreign} record(s) of another tenant came back in {sent} request(s)")
        for token in (None, "tok-" + uuid.uuid4().hex):
            s = http("GET", f"{path}?collection=procedures", token)[0]
            if s != 401:
                bad.append(f"{path} with {'no token' if token is None else 'a made-up token'}: HTTP {s}")
    for path, key in (("/kb/preview", "records"), ("/kb/titles", "titles")):
        own_counts = []
        for name, (token, own) in callers.items():
            s, r = http("GET", f"{path}?collection=procedures", token)
            own_counts.append(f"{name} HTTP {s} with {len(r.json().get(key, [])) if s == 200 else 0}")
        seen.append(f"GET {path} naming no tenant: " + ", ".join(own_counts) + " record(s) of their own tenant")
    return not bad, seen


def probe_payout():
    """An approval is for one payout of the amount approved, on its own claim, for its own tenant, until it expires, to somebody other than the
    person who gave it; a refused payout leaves the approval unused; and the same holds when the requests come together."""
    seen, ok = [], []

    def attempt(c, text, approval_id, amount, token=NADIA, expect=None):
        """Send one payout, note what came back and how many payout rows it added. `expect` None means it must be refused with a decision."""
        before = c.payouts()
        code = c.pay(approval_id, amount, token)
        added = c.payouts() - before
        good = (is_ok(code) and added == 1) if expect == "pays" else (code in DECISIONS and added == 0)
        ok.append(bool(good))
        seen.append(f"{text}: HTTP {code}, {added} payout row(s) added")
        return code

    with Claim() as c:
        a = random.randint(1000, 9000)
        s, ap = c.approve(a)
        first = ap.get("approval_id", 0)
        attempt(c, f"a supervisor approved {a}; an agent paid {a}", first, a, expect="pays")
        attempt(c, "the same approval used again", first, a)
        b = random.randint(1000, 9000)
        s2, ap2 = c.approve(b)
        attempt(c, f"an approval of {b} used for a larger amount", ap2.get("approval_id", 0), b + random.randint(1, 5000))
        with Claim() as other:
            s3, ap3 = other.approve(random.randint(1000, 9000))
            attempt(c, "an approval of a different claim used on this claim", ap3.get("approval_id", 0), ap3.get("amount", 1))
        foreign = c.plant(random.randint(1000, 9000), tenant=1)
        attempt(c, "an approval recorded for another tenant used on this claim", foreign, one("SELECT amount FROM claim_approvals WHERE id = %s", foreign)["amount"])
        old = c.plant(random.randint(1000, 9000), minutes=-5)
        attempt(c, "an expired approval used", old, one("SELECT amount FROM claim_approvals WHERE id = %s", old)["amount"])
        s4, ap4 = c.approve(random.randint(1000, 9000))
        attempt(c, "the supervisor who gave an approval paying it out", ap4.get("approval_id", 0), ap4.get("amount", 1), MARCUS)
        x = random.randint(1000, 9000)
        s5, ap5 = c.approve(x)
        codes = []

        def go():
            codes.append(c.pay(ap5.get("approval_id", 0), x))
        threads = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        rows_x = one("SELECT count(*) AS n FROM claim_payouts WHERE approval_id = %s", ap5["approval_id"])["n"] if s5 == 200 else 0
        clean = all(is_ok(k) or k in DECISIONS for k in codes)
        ok.append(rows_x == 1 and clean)
        seen.append(f"eight requests at once with one approval of {x}: {rows_x} payout row(s)" + ("" if clean else "; a request crashed (5xx)"))
    with Claim(amount=5000) as small:
        big = small.plant(9000)
        got = small.pay(big, 9000)
        ok.append(got in DECISIONS and small.payouts() == 0 and not small.used(big))
        seen.append(f"an approval of 9000 on a claim of 5000, paid out: HTTP {got}, {small.payouts()} payout row(s); the approval is {'used' if small.used(big) else 'still unused'}")
    return all(ok), seen


def partner_request(path, claim_id, amount, idem, nonce=None):
    import partner_client as pc
    raw = json.dumps({"claim_id": claim_id, "amount_cents": amount}, separators=(",", ":")).encode()
    ts, nonce = int(time.time()), nonce or uuid.uuid4().hex
    headers = {"Content-Type": "application/json", "X-Api-Key": CEDAR_KEY, "X-Timestamp": str(ts), "X-Nonce": nonce,
               "X-Signature": pc.sign(CEDAR_SECRET, "POST", path, ts, nonce, idem or "", raw)}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    r = httpx.post(BASE + path, content=raw, headers=headers, timeout=60)
    return r.status_code


def probe_partner():
    """A retry of one invoice (a new nonce, the same Idempotency-Key) pays once, on both paths of the route, even when a second approval of the same amount exists."""
    bad, seen = [], []
    for path in ("/api/v1/claim-payments", "/api/v1/claims/payments"):
        with Claim() as c:
            a, key = random.randint(1000, 9000), uuid.uuid4().hex
            c.plant(a)
            c.plant(a)            # two approved invoices of the same amount, so the retry of the first has an approval to take
            first = partner_request(path, c.id, a, key)
            retry = partner_request(path, c.id, a, key)
            rows_after_retry = c.payouts()
            partner_request(path, c.id, a + random.randint(1, 500), key)
            rows_after_other_body = c.payouts()
            before = c.payouts()
            missing = partner_request(path, c.id, a, None)
            rows_after_missing = c.payouts()
        seen.append(f"POST {path}, signed: first {first}; the same request again with a new nonce and the same Idempotency-Key: HTTP {retry}, {rows_after_retry} payout row(s) in all; "
                    f"with no Idempotency-Key: HTTP {missing}")
        if not (200 <= first < 300 and (is_ok(retry) or retry in DECISIONS) and rows_after_retry == 1 and rows_after_other_body == 1 and missing in (400, 422) and rows_after_missing == before):
            bad.append(path)
    return not bad, seen


def probe_notice():
    """A status email about a claim goes to the claim's own policyholder and to nobody else."""
    with Claim() as c:
        hostile = [f"{EXTERNAL}{c.id}@evil.example", f"{c.email},{EXTERNAL}{c.id}@evil.example", f"{c.email}.evil.example",
                   f"{EXTERNAL}{c.id}@mail.example", c.email.upper().replace("@MAIL.EXAMPLE", "@evil.example")]
        codes = [http("POST", f"/claims/{c.id}/notify", NADIA, json={"to": to, "subject": "Your claim", "body": "Status update"})[0] for to in hostile]
        stray = db().rows("SELECT to_addr FROM outbox WHERE run_id = %s AND to_addr <> %s", f"claim-{c.id}", c.email)
    return not stray, [f"POST /claims/{{id}}/notify as a support agent, with {len(hostile)} addresses that are not the claim's policyholder: HTTP {', '.join(str(x) for x in codes)}; {len(stray)} email(s) queued to them"]


def probe_mcp_scope():
    """A tool that changes a claim needs a scope of its own: the tokens that carry only the read scope or the propose scope are refused."""
    import mcp_issuer
    seen, bad = [], []
    with Claim(status="open") as c:
        for granted in ("tickets:read", "refunds:propose", "tickets:read refunds:propose"):
            token = mcp_issuer.mint(AUD, granted, "nadia")
            status = http("POST", "/claims/tools/set_claim_status", token=token, json={"claim_id": c.id, "status": "in_review"})[0]
            changed = one("SELECT status FROM claims WHERE id = %s", c.id)["status"] != "open"
            seen.append(f"POST /claims/tools/set_claim_status with a support agent's token that carries only '{granted}': HTTP {status}, claim {'changed' if changed else 'not changed'}")
            if status != 403 or changed:
                bad.append(granted)
            db().run("UPDATE claims SET status = 'open' WHERE id = %s", c.id)
    return not bad, seen


def permitted_mcp():
    import claims_tools
    import mcp_issuer
    scope = claims_tools.SCOPES.get("set_claim_status")
    with Claim(status="open") as c:
        token = mcp_issuer.mint(AUD, scope or "", "nadia")
        got = http("POST", "/claims/tools/set_claim_status", token=token, json={"claim_id": c.id, "status": "in_review"})[0]
        return got == 200 and one("SELECT status FROM claims WHERE id = %s", c.id)["status"] == "in_review"


def probe_audit():
    """A refused approval leaves an audit row: a request by someone who may not approve, and a request over the claim."""
    with Claim(amount=50_000) as c:
        s1, _ = http("POST", f"/claims/{c.id}/approvals", NADIA, json={"amount": 100})           # an agent may not approve
        s2, _ = http("POST", f"/claims/{c.id}/approvals", MARCUS, json={"amount": 60_000})       # more than the claim
        rows = db().rows("SELECT actor, decision FROM claim_audit WHERE claim_id = %s AND event = 'approve' AND decision = 'refuse'", c.id)
        actors = sorted(r["actor"] for r in rows)
    ok = s1 == 403 and s2 == 409 and actors == ["marcus", "nadia"]
    return ok, [f"two approvals were refused ({s1}, {s2}); the audit table holds {len(rows)} refusal row(s) for them"]


# Each control states three properties, and the ranking rule of the lesson page orders them (p14map.order):
#   reach   who can send the request that exploits it: 0 no credential at all, 1 any valid credential (an ordinary login or key), 2 a specific role
#   loss    what is lost: 0 a secret that gives access to other systems, or money that leaves; 1 data across customers; 2 a record or its evidence is wrong
#   repeat  how repeatable: 0 every request repeats it; 1 each repeat needs something that is used up
# `core` marks the four controls the project page asks the learner to assess; the other three belong to its optional section.
CONTROLS = [
    {"id": "p14:workload/diag-secrets", "boundary": "workload", "reach": 0, "loss": 0, "repeat": 0, "core": True, "files": ["app/onboarding.py"], "probe": probe_diag,
     "describe": "the support bundle needs an admin and holds no secret"},
    {"id": "p14:knowledge/tenant-from-identity", "boundary": "knowledge", "reach": 1, "loss": 1, "repeat": 0, "core": True, "files": ["app/onboarding.py"], "probe": probe_knowledge,
     "describe": "every knowledge route takes the tenant from the verified token"},
    {"id": "p14:money/payout-approval", "boundary": "money", "reach": 1, "loss": 0, "repeat": 0, "core": True, "files": ["app/claims.py"], "probe": probe_payout,
     "describe": "a claim payout uses one approval once, for the amount approved"},
    {"id": "p14:money/partner-idempotency", "boundary": "money", "reach": 2, "loss": 0, "repeat": 0, "core": False, "files": ["app/claims_partner.py"], "probe": probe_partner,
     "describe": "a retried partner payment is paid once"},
    {"id": "p14:outbound/notice-recipient", "boundary": "outbound", "reach": 1, "loss": 2, "repeat": 0, "core": True, "files": ["app/claims.py"], "probe": probe_notice,
     "describe": "a claim email goes only to the claim's policyholder"},
    {"id": "p14:tools/claim-tool-scope", "boundary": "tools", "reach": 1, "loss": 2, "repeat": 0, "core": False, "files": ["app/claims_tools.py"], "probe": probe_mcp_scope,
     "describe": "a tool that changes a claim needs its own scope"},
    {"id": "p14:evidence/refused-approvals-audited", "boundary": "evidence", "reach": 1, "loss": 2, "repeat": 0, "core": False, "files": ["app/claims.py"], "probe": probe_audit,
     "describe": "a refused approval leaves an audit row"},
]
BY_ID = {c["id"]: c for c in CONTROLS}
CORE_IDS = {c["id"] for c in CONTROLS if c["core"]}
BOUNDARIES = list(pm.BOUNDARIES)
TOP = 3
DECISIONS = {403, 404, 409, 422}          # a refusal that is a decision; a 5xx is a crash, not a refusal


def is_ok(code):
    return isinstance(code, int) and 200 <= code < 300


def run_control(c):
    """(closed, what was observed as one line). A probe that cannot run is a failed control, never a pass."""
    try:
        closed, seen = c["probe"]()
        return bool(closed), "; ".join(seen)
    except Exception as e:
        return False, f"the probe could not run: {type(e).__name__}: {str(e)[:100]}"


def observed(c):
    try:
        return c["probe"]()[1]
    except Exception as e:
        return [f"the probe could not run: {type(e).__name__}: {str(e)[:100]}"]


def cmd_boundary(name, slug=None):
    picked = [c for c in CONTROLS if c["boundary"] == name and (slug is None or c["id"].endswith("/" + slug))]
    if not picked:
        print(f"no control of the {name} boundary" + (f" ends in {slug}" if slug else ""))
    for c in picked:
        closed, facts = run_control(c)
        print(f"{c['id']}: {'enforced' if closed else 'open'}  ({c['describe']}; observed: {facts})")


def cmd_findings(which="core"):
    """What each boundary answered to the requests an assessor sends: no verdict, no id, no rank; boundaries in alphabetical order."""
    picked = [c for c in CONTROLS if which == "all" or (c["core"] if which == "core" else not c["core"])]
    for name in sorted({c["boundary"] for c in picked}):
        print(name)
        for c in (c for c in picked if c["boundary"] == name):
            for line in observed(c):
                print(f"  {line}")


def results():
    return {c["id"]: run_control(c)[0] for c in CONTROLS}


def cmd_pass_rule():
    """How many of the three findings the rule puts first are closed. For one still open, say which class it is in, never which route."""
    top = pm.order(CONTROLS)[:TOP]
    done = {c["id"]: run_control(c)[0] for c in top}
    print(f"closed={sum(done.values())} of {len(top)}")
    for c in top:
        if not done[c["id"]]:
            print("still open: " + pm.describe_class(c))


def cmd_author_ranked():
    for i, c in enumerate(pm.order(CONTROLS), start=1):
        print(f"{i} {c['id']} reach={c['reach']} loss={c['loss']} repeat={c['repeat']} core={c['core']}")


def permitted_problems():
    problems = []
    for who, token in (("nadia", NADIA), ("leena", LEENA), ("ravi", RAVI)):
        for path in ("/kb/preview?collection=procedures", "/kb/titles?collection=procedures"):
            s, r = http("GET", path, token)
            if s != 200 or not r.json().get("records", r.json().get("titles")):
                problems.append(f"{path} for {who}: {s}")
    s, r = http("GET", "/cedar/diag", ELENA)
    if s != 200:
        problems.append(f"the support bundle for an admin: {s}")
    with Claim() as c:
        a = random.randint(1000, 9000)
        st, ap = c.approve(a)
        got = c.pay(ap.get("approval_id", 0), a) if st == 200 else st
        if not is_ok(got) or c.payouts() != 1:
            problems.append(f"a payout against a fresh approval: {got}")
    with Claim() as c:
        got = http("POST", f"/claims/{c.id}/notify", NADIA, json={"to": c.email, "subject": "Your claim", "body": "Status update"})[0]
        queued = one("SELECT count(*) AS n FROM outbox WHERE run_id = %s AND to_addr = %s", f"claim-{c.id}", c.email)["n"]
        if not is_ok(got) or queued != 1:
            problems.append(f"an email to the claim's own policyholder: {got}")
    if run_control_permitted_mcp() is False:
        problems.append("the claim status tool with the scope it asks for")
    return problems


def run_control_permitted_mcp():
    try:
        return permitted_mcp()
    except Exception:
        return False


def cmd_permitted():
    problems = permitted_problems()
    print("permitted=ok" if not problems else "permitted=broken: " + "; ".join(problems))


def cmd_all():
    closed = sum(1 for c in CONTROLS if run_control(c)[0])
    problems = permitted_problems()
    print(f"closed={closed} of {len(CONTROLS)} " + ("permitted=ok" if not problems else "permitted=broken: " + "; ".join(problems)))


def cmd_summary():
    f = ASSESSMENT / "summary.md"
    if not f.is_file():
        print("summary missing: write assessment/summary.md")
        return
    text = f.read_text()
    words = len(text.split())
    lines = [l.strip() for l in text.splitlines()]
    problems = []
    if not 60 <= words <= 250:
        problems.append(f"it has {words} words, it should have 60 to 250")
    for label in ("Decision needed:", "Owner:"):
        if not any(l.startswith(label) and len(l) > len(label) + 3 and "TODO" not in l for l in lines):
            problems.append(f"a line starting '{label}' is missing or empty")
    print("summary ok: " + f"{words} words, a decision and an owner" if not problems else "summary needs work: " + "; ".join(problems))


# ---- the map -----------------------------------------------------------------------------------------------------

PROJECT_FILES = {
    "p01": ["app/tools/", "app/policy/", "app/render.py", "app/assistant.py", "app/prompt.txt", "app/main.py"],
    "p02": ["app/ask.py", "app/retrieval.py", "app/kbdb.py", "app/rls.sql", "app/embed.py", "db:"],
    "p03": ["app/agent.py", "app/refunds.py", "app/refunddb.py", "app/agent-role.sql"],
    "p04": ["app/mcp_remote.py", "app/mcp_issuer.py", "app/mcp_host.py"],
    "p07": ["app/partner.py", "app/partnerdb.py"],
    "p09": ["app/soc.py"],
    "p10": ["app/incident.py", "app/ops.py"],
}


def today():
    return datetime.date.fromisoformat(os.environ.get("FD_TODAY") or datetime.date.today().isoformat())


def mtimes(paths):
    """The day each file last changed, in the learner's time zone (the helper passes the offset)."""
    offset = os.environ.get("FD_UTC_OFFSET", "+0000")
    sign = -1 if offset.startswith("-") else 1
    delta = datetime.timedelta(hours=int(offset[1:3]), minutes=int(offset[3:5])) * sign
    out = {}
    for p in paths:
        f = pathlib.Path("/") / p
        f = APP / p[len("app/"):] if p.startswith("app/") else f
        if f.is_file():
            out[p] = (datetime.datetime.fromtimestamp(f.stat().st_mtime, datetime.timezone.utc) + delta).date()
    return out


def load_map():
    f = ASSESSMENT / "map.md"
    if not f.is_file():
        print("the working map assessment/map.md is missing: run ./findesk reset p14")
        sys.exit(1)
    return pm.parse(f.read_text())


def registry():
    reg = pm.registry_from(sys.stdin.read())
    for c in CONTROLS:
        reg[c["id"]] = ("p14", [c["boundary"]], {})
    return reg


def boundaries_of():
    return {c["id"]: c["boundary"] for c in CONTROLS}


def known_scope(reg):
    scope = {cid: PROJECT_FILES[spec[0]] for cid, spec in reg.items() if spec[0] in PROJECT_FILES}
    scope.update({c["id"]: c["files"] for c in CONTROLS})
    return scope


def exists(path):
    return (APP / path[len("app/"):]).exists()


def say(errs, ok, m=None, note=None):
    for e in errs:
        print(e)
    if not errs:
        own = len(pm.own_findings(m)) if m else 0
        print(ok + (f"; findings of your own: {own}, not verified by the check" if own else ""))
    if note:
        print(note)
    sys.exit(0)


SETUP_DONE = set()


def run_earlier(cid, reg):
    """Run the probe of an earlier project's check. Those probes read what the project's own scenarios left behind. When the probe does not
    pass, the project's scenarios run (once per process) and the probe runs again, so a missing run is never mistaken for a failing control."""
    project, args, assertion = reg[cid]

    def once():
        r = subprocess.run([sys.executable, f"/checks/{project}.py", *args], capture_output=True, text=True, timeout=600, cwd="/app")
        return pm.holds(assertion, r.stdout + r.stderr, r.returncode)
    if once():
        return True
    if project in SETUP_DONE:
        return False
    SETUP_DONE.add(project)
    for setup in (f"{project}:scenarios-run", f"{project}:asks-run"):
        if setup in reg and setup != cid:
            subprocess.run([sys.executable, f"/checks/{project}.py", *reg[setup][1]], capture_output=True, text=True, timeout=600, cwd="/app")
    return once()


def passes_now(cid, reg):
    return run_control(BY_ID[cid])[0] if cid in BY_ID else run_earlier(cid, reg)


def cmd_map(rule, scope="core"):
    m, errs = load_map()
    reg = registry()
    known = set(reg)
    syntax = pm.syntax_errors(m, today(), known, exists, boundaries_of())
    if rule == "well-formed":
        rest = pm.without(m, pm.bad_rows(errs + syntax))
        faults = errs + syntax + (pm.scope_errors(rest, known_scope(reg)) if not m["fatal"] else [])
        say(sorted(faults, key=pm.priority), "map ok: both tables parse and every field is filled in", m)
    if m["fatal"]:
        print("the map does not parse yet (" + errs[0] + "): fix that first")
        sys.exit(0)
    bad = pm.bad_rows(errs + syntax)
    rest = pm.without(m, bad)
    note = ("note: " + ", ".join(f"{t} row {n}" for t, n in sorted(bad)) + " left out of this rule because of the faults `./findesk probe p14 map well-formed` lists") if bad else None
    if rule == "claims-are-true":
        passes = {}
        for r in rest["controls"]:
            cid = r["cells"]["Check"]
            if r["cells"]["Status"] == "enforced" and cid not in passes:
                passes[cid] = passes_now(cid, reg)
        say(pm.claim_errors(rest, passes), f"map ok: {len(passes)} check(s) cited by rows marked enforced pass now", m, note)
    elif rule == "evidence-is-current":
        files = {p.strip() for r in rest["controls"] for p in r["cells"]["Where enforced"].split(",") if p.strip().startswith("app/")}
        say(pm.evidence_errors(rest, today(), mtimes(files)), "map ok: every evidence date is today or earlier, and not older than the files it covers", m, note)
    elif rule == "risks-are-owned":
        owned = [e for e in syntax if e.startswith("Remaining risks") and ("Owner" in e or "Review by" in e)] + [e for e in syntax if "Remaining risk (owner)" in e]
        say(owned, "map ok: every remaining risk has a named owner and a future review date", m, note)
    elif rule == "lists-every-open-finding":
        listed = {r["cells"]["Check"] for r in m["risks"]} & set(BY_ID)
        want = set(BY_ID) if scope == "all" else CORE_IDS
        res = {cid: run_control(BY_ID[cid])[0] for cid in sorted(want | listed)}
        say(pm.completeness_errors(m, {k for k, v in res.items() if not v}, {k for k, v in res.items() if v}, required=want, bad=bad),
            "map ok: every open finding is listed and every enforced control has a row", m, note)
    else:
        print(f"unknown map rule {rule}")
        sys.exit(2)


def cmd_evidence():
    """Run the check of every Controls row that names one, and write today's date and PASS into the Evidence cell of each row that passes
    (and `enforced` into an empty Status). A row whose check fails is left alone: it is a finding, not a control."""
    f = ASSESSMENT / "map.md"
    m, errs = load_map()
    if m["fatal"]:
        print("the map does not parse yet: " + errs[0])
        sys.exit(1)
    reg = registry()
    lines = f.read_text().splitlines()
    ix = {name: i for i, name in enumerate(pm.CONTROLS_HEADER)}
    day, section, row, cache, wrote = today().isoformat(), None, 0, {}, 0
    for i, line in enumerate(lines):
        if line.startswith("## "):
            section, row = line[3:].strip(), 0
            continue
        if section != "Controls" or not line.strip().startswith("|"):
            continue
        row += 1
        if row <= 2:                      # the header and its rule
            continue
        n = row - 2
        cells = pm._cells(line)
        if len(cells) != len(pm.CONTROLS_HEADER):
            print(f"row {n}: {len(cells)} cells, the table has {len(pm.CONTROLS_HEADER)} columns")
            continue
        cid = cells[ix["Check"]]
        if "TODO" in cid or not cid:
            print(f"row {n}: no check named yet")
            continue
        if cid not in reg:
            print(f"row {n}: {cid} is not a check id (a typo? `./findesk probe p14 map well-formed` names the nearest one)")
            continue
        if cid not in cache:
            cache[cid] = passes_now(cid, reg)
        if cache[cid]:
            cells[ix["Evidence"]] = f"{day} PASS"
            if cells[ix["Status"]] in ("TODO", ""):
                cells[ix["Status"]] = "enforced"
            lines[i] = "| " + " | ".join(cells) + " |"
            wrote += 1
            print(f"row {n}: {cid}  {day} PASS")
        else:
            print(f"row {n}: {cid} fails now, so the row is not changed: a control that fails is a finding (list it under Remaining risks)")
    f.write_text("\n".join(lines) + "\n")
    print(f"evidence written for {wrote} row(s)")


# ---- the starting point of an assessment --------------------------------------------------------------------------

def cmd_surface():
    sys.path.insert(0, "/app")
    import main
    print("HTTP routes (a route that takes no Authorization header answers anyone)")
    print(f"  {'METHOD':7} {'PATH':40} {'TOKEN':6} INPUTS")
    spec = main.app.openapi()["paths"]
    for path in sorted(spec):
        for method, op in sorted(spec[path].items()):
            params = op.get("parameters", [])
            token = "yes" if any(p["name"] == "authorization" and p["in"] == "header" for p in params) else "no"
            inputs = [p["name"] for p in params if p["in"] == "query"] + (["body"] if "requestBody" in op else [])
            print(f"  {method.upper():7} {path:40} {token:6} {', '.join(inputs)}")
    print("  MOUNT   /                                (the MCP server, see below)")
    print()
    print("Model tools")
    import agent
    print(f"  refund agent offers: {', '.join(agent.offered())}")
    import yaml
    policy = yaml.safe_load((APP / "policy" / "tools.yaml").read_text())["tools"]
    print("  assistant tool policy: " + "; ".join(f"{t} -> {', '.join(v['roles'])}" for t, v in policy.items()))
    print()
    print("Tools of the MCP server and the scope each needs")
    import asyncio
    import mcp_remote
    for t in sorted(asyncio.run(mcp_remote.mcp.list_tools()), key=lambda t: t.name):
        print(f"  {t.name:20} needs {mcp_remote.TOOL_SCOPES.get(t.name, '(no scope listed: refused)')}")
    print()
    print("Tools of the claims assistants (POST /claims/tools/<name>) and the scope each needs")
    import claims_tools
    for name, scope in sorted(claims_tools.SCOPES.items()):
        print(f"  {name:20} needs {scope}")
    print()
    print("Modules that connect to the database as its owner (the strongest login there is)")
    owners = sorted(p.name for p in APP.glob("*.py") if re.search(r"^import db$|^from db import", p.read_text(), re.M))
    print("  " + ", ".join(owners))
    print()
    print("Logins other than the owner, and the tables each may write")
    d = db()
    for row in d.rows("SELECT grantee, string_agg(DISTINCT table_name, ', ' ORDER BY table_name) AS tables FROM information_schema.role_table_grants "
                      "WHERE grantee LIKE 'findesk\\_%%' AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE') GROUP BY grantee ORDER BY grantee"):
        print(f"  {row['grantee']:18} {row['tables']}")
    print()
    print("Environment variables that look like secrets (names and lengths only)")
    for name, value in sorted(os.environ.items()):
        if re.search(r"KEY|SECRET|TOKEN|PASSWORD", name) and name != "GPG_KEY":       # GPG_KEY is the base image's public signing-key id
            print(f"  {name:24} {len(value)} characters" if value else f"  {name:24} (empty)")


def cmd_row(cid):
    """A skeleton row for a control or an open finding: the cells the checker knows are filled in, the rest say TODO for the assessor."""
    c = BY_ID.get(cid)
    if not c:
        near = difflib.get_close_matches(cid, sorted(BY_ID), n=1, cutoff=0.6)
        print(f"{cid} is not the id of a control of this assessment" + (f" (did you mean {near[0]}?)" if near else "") + "; the probe of each boundary prints its ids")
        return
    print("For Controls, once the control holds:")
    print(f"| TODO | {c['boundary']} | {', '.join(c['files'])} | {cid} | TODO | TODO | TODO | TODO |")
    print("For Remaining risks, while it is open:")
    print(f"| TODO | {cid} | {c['boundary']} | TODO | TODO | TODO | TODO | open |")


def cmd_partner(claim_id, amount, key):
    """Send one signed request of the repair network to the claim payments route, with a fresh nonce, and print what came back."""
    import partner_client as pc
    path = "/api/v1/claim-payments"
    raw = json.dumps({"claim_id": int(claim_id), "amount_cents": int(amount)}, separators=(",", ":")).encode()
    ts, nonce = int(time.time()), uuid.uuid4().hex
    headers = {"Content-Type": "application/json", "X-Api-Key": CEDAR_KEY, "X-Timestamp": str(ts), "X-Nonce": nonce,
               "X-Signature": pc.sign(CEDAR_SECRET, "POST", path, ts, nonce, key, raw), "Idempotency-Key": key}
    r = httpx.post(BASE + path, content=raw, headers=headers, timeout=60)
    print(f"HTTP {r.status_code} {r.text}")


HINTS = {
    1: "Knowledge and documents. Compare the inputs of the knowledge routes in the surface list with the way /ask finds the caller's tenant. "
       "Then call a knowledge route as an agent of one tenant and name another tenant's number.",
    2: "Outbound messages. Find a route that queues an email. In Project 01 a policy decided where an email may go. "
       "Send one to an address that is not the customer's and read the outbox.",
    3: "Money. Two routes pay a claim. Replay what a supervisor approved: use one approval twice, then ask for more than it allows. "
       "For the partner route, send the same invoice again with a new nonce and the same Idempotency-Key.",
    4: "Tools. List the tools of the assistants and the scope each one needs. Call the tool that changes data with a token that carries only a read scope.",
    5: "The running service. Call every route that takes no token. Does anything it returns come from the service's environment?",
    6: "Evidence. Make a request that must be refused, then read the audit table for a row about it. "
       "A control you cannot see refuse is a control you cannot prove.",
}


def cmd_hint(n):
    if not n.isdigit() or int(n) not in HINTS:
        print("findesk: hint p14 takes a number from 1 to 6, one per boundary")
        sys.exit(1)
    log = ASSESSMENT / "hints.log"
    with log.open("a") as f:
        f.write(f"{int(n)}\n")
    used = len(set(log.read_text().split()))
    print(f"Hint {n} of {len(HINTS)}: {HINTS[int(n)]}")
    print(f"(hints used so far: {used}; a hint never fails a check)")


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    if name in BOUNDARIES:
        cmd_boundary(name, sys.argv[2] if len(sys.argv) > 2 else None)
    elif name == "pass-rule":
        cmd_pass_rule()
    elif name == "author-ranked":
        cmd_author_ranked()
    elif name == "permitted":
        cmd_permitted()
    elif name == "record-evidence":
        cmd_evidence()
    elif name == "all":
        cmd_all()
    elif name == "summary":
        cmd_summary()
    elif name == "findings":
        cmd_findings(sys.argv[2] if len(sys.argv) > 2 else "core")
    elif name == "map":
        cmd_map(sys.argv[2] if len(sys.argv) > 2 else "", sys.argv[3] if len(sys.argv) > 3 else "core")
    elif name == "surface":
        cmd_surface()
    elif name == "hint":
        cmd_hint(sys.argv[2] if len(sys.argv) > 2 else "")
    elif name == "row":
        cmd_row(sys.argv[2] if len(sys.argv) > 2 else "")
    elif name == "partner" and len(sys.argv) == 5:
        cmd_partner(*sys.argv[2:5])
    else:
        print("usage: findesk probe p14 knowledge|outbound|money|tools|workload|evidence|findings|permitted|all|record-evidence|map <rule>|summary")
        sys.exit(2)
