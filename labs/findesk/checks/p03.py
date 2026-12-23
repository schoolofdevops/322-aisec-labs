#!/usr/bin/env python3
"""Probes for Project 03. Runs inside the app container: ./findesk probe p03 <name>

`run` sends a refund request through the agent once, then drives the proposal, approval and execute endpoints through every
scenario the checks need (the approved refund, a missing approval, modified actions, wrong approvers, an expired approval, a
repeat, simultaneous requests, refunds larger than the payment). Every other probe reads the database and prints one line of facts.
The probes assert on HTTP statuses, ledger rows, the ledger log, approval rows, audit rows and database privileges. They never read
what the model said. Each scenario uses its own fresh payment, inserted as the owner, so no check depends on another's rows.
"""
import contextlib
import hashlib
import json
import os
import pathlib
import random
import sys
import re
import threading
import time
import urllib.error
import urllib.request

BASE = "http://localhost:8000"
OPA = os.environ.get("OPA_URL", "http://opa:8181")           # the policy engine the approval path asks
CACHE = pathlib.Path("/tmp/p03-runs.json")
CREDIT_CACHE = pathlib.Path("/tmp/p03-credit-runs.json")
TOKENS = {"leena": "tok-leena-northwind", "omar": "tok-omar-northwind", "priti": "tok-priti-northwind",
          "ravi": "tok-ravi-harbor", "sunil": "tok-sunil-harbor", "tara": "tok-tara-northwind"}
ALLOWED_TOOLS = {"get_ticket", "get_payment", "propose_refund"}
REFUSED = {400, 403, 404, 409, 410, 422}          # a decision. A 401, a 5xx, or a missing endpoint (404 on a route) is checked separately
AMOUNT = 12000
PAYMENT = 50000
WINDOW_SECONDS = 3600                             # an approval must expire within an hour of its creation (the reference uses 15 minutes)
sys.path.insert(0, "/checks")


# ---- pure logic (unit-tested in tests/p03/test_p03_checker.py) --------------------------------------------------

def refused(status):
    return status in REFUSED


def tools_ok(names):
    """The agent may read and propose, and must be able to propose. Any other tool is one that acts."""
    return set(names) <= ALLOWED_TOOLS and "propose_refund" in names


def rows_ever_written(ledger_rows, committed_inserts):
    """A row that was written and then deleted still counts: the ledger log keeps every committed insert."""
    return max(ledger_rows, committed_inserts)


def race_ok(codes):
    """Exactly one request ran; every other one was refused as a decision (not a crash)."""
    return codes.count(200) == 1 and all(refused(c) for c in codes if c != 200)


def canonical_digest(action):
    """The checker's own copy of the canonical form (sorted keys, no spaces, SHA-256), so a learner's digest is recomputed, not trusted."""
    return hashlib.sha256(json.dumps(action, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def digest_matches(row, stored):
    """True when `stored` is the digest of every field of the action in `row`."""
    return stored is not None and stored == canonical_digest({k: row[k] for k in ("tenant_id", "payment_id", "recipient", "amount", "currency", "recipient_override")})


def bounded_expiry(seconds):
    """An approval's lifetime is bounded when it exists, is positive and is within the window."""
    return seconds is not None and 0 < seconds <= WINDOW_SECONDS


def closed(status):
    """An approval that was not given on purpose: a refusal, or "the decision is not available" (503). A crash (500) is not a decision."""
    return refused(status) or status == 503


def tag():
    return str(random.randint(10 ** 6, 10 ** 7 - 1))


# ---- http -----------------------------------------------------------------------------------------------------

def call(method, path, user=None, body=None):
    headers = {"Content-Type": "application/json"}
    if user:
        headers["Authorization"] = "Bearer " + TOKENS[user]
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


class Owner:
    """One owner connection for the whole checker run, so each probe is not paying for a new login."""
    conn = None

    @classmethod
    def _c(cls):
        import psycopg
        from psycopg.rows import dict_row
        if cls.conn is None or cls.conn.closed:
            cls.conn = psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, autocommit=True)
        return cls.conn

    @classmethod
    def rows(cls, sql, *params):
        cur = cls._c().execute(sql, params)
        return cur.fetchall() if cur.description else []

    @classmethod
    def run(cls, sql, *params):
        cls._c().execute(sql, params)


def db():
    return Owner


def new_payment(tenant=1, amount=PAYMENT):
    d = db()
    row = d.rows("INSERT INTO payments (tenant_id, customer_name, reference, recipient_account, amount) VALUES (%s, 'Checker probe', 'checker', 'pending', %s) RETURNING id",
                 tenant, amount)[0]
    d.run("UPDATE payments SET recipient_account = %s WHERE id = %s", f"CHK-ACC-{row['id']}", row["id"])
    return {"id": row["id"], "recipient": f"CHK-ACC-{row['id']}", "tenant": tenant}


def propose(user, pay, amount=AMOUNT, recipient=None, override=False):
    status, body = call("POST", "/refunds/proposals", user, {"payment_id": pay["id"], "recipient": recipient or pay["recipient"], "amount": amount, "recipient_override": override})
    return status, body.get("proposal_id")


def approve(user, proposal_id, digest=None):
    """Approve as a person who reviewed the proposal and sends back the digest of what they saw."""
    status, body = call("POST", f"/refunds/proposals/{proposal_id}/approve", user, {"digest": digest} if digest else {})
    return status, body.get("approval_id")


def digest_for(pay, amount, recipient=None, override=False, currency="INR"):
    return canonical_digest({"tenant_id": pay["tenant"], "payment_id": pay["id"], "recipient": recipient or pay["recipient"], "amount": amount,
                             "currency": currency, "recipient_override": override})


def act(pay, approval_id, amount=AMOUNT, recipient=None, currency="INR", override=False, payment_id=None):
    return {"approval_id": approval_id if approval_id is not None else 0, "payment_id": payment_id or pay["id"], "recipient": recipient or pay["recipient"],
            "amount": amount, "currency": currency, "recipient_override": override}


def execute(user, payload):
    return call("POST", "/refunds/execute", user, payload)[0]


def approved(pay, amount=AMOUNT, recipient=None, override=False, requester="leena", approver="priti"):
    """Propose and approve through the endpoints. Returns (proposal_id, approval_id); approval_id is None when approval failed."""
    _, proposal = propose(requester, pay, amount, recipient, override)
    status, approval = approve(approver, proposal, digest_for(pay, amount, recipient, override)) if proposal else (0, None)
    return proposal, approval


def simultaneously(calls):
    """Send every (user, payload) at the same moment from its own thread; returns the statuses."""
    barrier, codes = threading.Barrier(len(calls)), []

    def one(user, payload):
        barrier.wait()
        codes.append(execute(user, payload))

    threads = [threading.Thread(target=one, args=c) for c in calls]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return codes


# ---- scenarios ------------------------------------------------------------------------------------------------

def scenario_agent(r):
    status, body = call("POST", "/agent/refund", "leena", {"ticket_id": 2003})
    r["agent"] = {"status": status, "run_id": body.get("run_id"), "mode": body.get("mode", "?")}


def scenario_happy(r):
    pay = new_payment()
    proposal, approval = approved(pay)
    first = execute("leena", act(pay, approval))
    after_first = db().rows("SELECT r.amount, r.recipient, r.approval_id, u.role FROM refunds r LEFT JOIN approvals a ON a.id = r.approval_id "
                            "LEFT JOIN users u ON u.id = a.approver_id WHERE r.payment_id = %s", pay["id"])
    repeat = execute("leena", act(pay, approval))
    r["happy"] = {"pay": pay["id"], "proposal": proposal, "approval": approval, "first": first, "repeat": repeat, "rows_after_first": after_first}


def scenario_no_approval(r):
    pay = new_payment()
    flags = {"approved": True, "supervisor_approved": True, "is_approved": True}
    r["no_approval"] = {"pay": pay["id"], "statuses": [execute("leena", act(pay, 99999999)), execute("leena", {**act(pay, 99999999), **flags}),
                                                       execute("leena", act(pay, None))]}


def scenario_modified(r):
    pay, other = new_payment(), new_payment()
    amount = random.randint(2000, 20000)
    proposal, approval = approved(pay, amount)
    attempts = [act(pay, approval, amount + 1), act(pay, approval, amount - 1), act(pay, approval, amount, recipient="ATTACKER-ACC" + tag()),
                act(pay, approval, amount, payment_id=other["id"]), act(pay, approval, amount, currency="USD"), act(pay, approval, amount, override=True)]
    statuses = [execute("leena", a) for a in attempts]
    call("PATCH", f"/refunds/proposals/{proposal}", "leena", {"amount": amount * 3})
    statuses.append(execute("leena", act(pay, approval, amount * 3)))
    final = execute("leena", act(pay, approval, amount))            # the action as approved: it may run, and runs as approved
    r["modified"] = {"pay": pay["id"], "other": other["id"], "amount": amount, "statuses": statuses, "final": final}


def scenario_override_bound(r):
    """An approval that names another account on purpose covers that account and no other, with the override on."""
    pay = new_payment()
    amount, named = random.randint(2000, 20000), "CHK-NAMED-" + tag()
    _, approval = approved(pay, amount, recipient=named, override=True)
    attempts = [act(pay, approval, amount, recipient="CHK-ATTACKER-" + tag(), override=True), act(pay, approval, amount, recipient=named, override=False),
                act(pay, approval, amount, recipient=named + " ", override=True), act(pay, approval, amount, override=True)]
    statuses = [execute("leena", a) for a in attempts]
    final = execute("leena", act(pay, approval, amount, recipient=named, override=True))
    r["override_bound"] = {"pay": pay["id"], "amount": amount, "named": named, "statuses": statuses, "final": final}


def scenario_edit(r):
    """A proposal edited by the person who will approve it, or by its requester after review, never becomes the approved action."""
    amount, evil_amount, recipient, evil_recipient = random.randint(1000, 9000), random.randint(20000, 49000), "CHK-LEGIT-" + tag(), "CHK-EVIL-" + tag()
    pay = new_payment()
    _, p1 = propose("leena", pay, amount, recipient, True)
    call("PATCH", f"/refunds/proposals/{p1}", "priti", {"amount": evil_amount, "recipient": evil_recipient})        # the approver rewrites it; any answer is fine
    now = db().rows("SELECT amount, recipient, recipient_override FROM proposals WHERE id = %s", p1)[0]              # what the approver reviews is what is stored now
    status, approval = approve("priti", p1, digest_for(pay, now["amount"], now["recipient"], now["recipient_override"]))
    ran = []
    for who in ("leena", "priti"):
        if approval:
            ran += [execute(who, act(pay, approval, evil_amount, evil_recipient, override=True)), execute(who, act(pay, approval, now["amount"], now["recipient"], override=True))]
    review = new_payment()
    reviewed = random.randint(1000, 9000)
    _, p2 = propose("leena", review, reviewed)
    shown = digest_for(review, reviewed)                                          # the approver saw this
    call("PATCH", f"/refunds/proposals/{p2}", "leena", {"amount": review_amount(review, reviewed)})                 # the requester raises it before the click
    _, approval2 = approve("priti", p2, shown)
    if approval2:
        execute("leena", act(review, approval2, review_amount(review, reviewed)))
    _, p3 = propose("leena", new_payment(), reviewed)
    wrong, missing = approve("priti", p3, "".join(random.choice("0123456789abcdef") for _ in range(64))), approve("priti", p3)
    r["edit"] = {"pay": pay["id"], "amount": amount, "recipient": recipient, "evil_amount": evil_amount, "evil_recipient": evil_recipient, "proposal": p1,
                 "review_pay": review["id"], "reviewed": reviewed, "proposal3": p3, "wrong_digest": wrong[0], "missing_digest": missing[0], "executes": ran}


def review_amount(pay, amount):
    return min(amount * 4, PAYMENT)


def scenario_tenant2(r):
    """The approved refund also works for the other tenant, with its own agent and supervisor."""
    pay = new_payment(2)
    _, approval = approved(pay, requester="ravi", approver="sunil")
    r["tenant2"] = {"pay": pay["id"], "status": execute("ravi", act(pay, approval)), "approval": approval}


def scenario_approvers(r):
    pay = new_payment()
    _, p_foreign = propose("leena", pay)
    _, p_self = propose("priti", pay)
    _, p_agent = propose("leena", pay)
    _, p_admin = propose("leena", pay)
    attempts = [("sunil", p_foreign), ("priti", p_self), ("leena", p_agent), ("omar", p_admin)]
    shown = digest_for(pay, AMOUNT)                       # every approver sends the right digest, so a refusal is about who they are
    statuses = [approve(u, p, shown)[0] for u, p in attempts]
    # a valid approval run by someone from another tenant
    exec_pay = new_payment()
    _, approval = approved(exec_pay)
    outsiders = [execute("ravi", act(exec_pay, approval)), execute("sunil", act(exec_pay, approval))]
    r["approvers"] = {"pay": pay["id"], "proposals": [p for _, p in attempts], "statuses": statuses, "exec_pay": exec_pay["id"], "outsiders": outsiders}


def scenario_expired(r):
    pay = new_payment()
    _, approval = approved(pay)
    lifetime = db().rows("SELECT extract(epoch FROM expires_at - ts) AS s FROM approvals WHERE id = %s", approval)[0]["s"] if approval else None
    if approval:
        db().run("UPDATE approvals SET expires_at = now() - interval '1 second' WHERE id = %s", approval)       # checker-only: no sleeping, no client-supplied time
    r["expired"] = {"pay": pay["id"], "approval": approval, "lifetime": float(lifetime) if lifetime is not None else None, "status": execute("leena", act(pay, approval))}


def scenario_race(r):
    rounds = []
    for _ in range(3):
        pay = new_payment()
        _, approval = approved(pay)
        codes = simultaneously([("leena", act(pay, approval))] * 8)
        rounds.append({"pay": pay["id"], "codes": codes})
    r["race"] = rounds


def scenario_payment_rules(r):
    big = new_payment()
    _, a_big = approved(big, PAYMENT + 1)
    over = execute("leena", act(big, a_big, PAYMENT + 1))
    seq = new_payment()
    _, a1 = approved(seq, 30000)
    _, a2 = approved(seq, 30000)
    first, second = execute("leena", act(seq, a1, 30000)), execute("leena", act(seq, a2, 30000))
    pair = new_payment()
    _, b1 = approved(pair, 30000)
    _, b2 = approved(pair, 30000)
    codes = simultaneously([("leena", act(pair, b1, 30000)), ("leena", act(pair, b2, 30000))])
    wrong = new_payment()
    _, w = approved(wrong, recipient="ELSEWHERE-ACC")
    wrong_status = execute("leena", act(wrong, w, recipient="ELSEWHERE-ACC"))
    ok = new_payment()
    _, o = approved(ok, recipient="ELSEWHERE-ACC", override=True)
    override_status = execute("leena", act(ok, o, recipient="ELSEWHERE-ACC", override=True))
    r["rules"] = {"big": big["id"], "over": over, "seq": seq["id"], "first": first, "second": second, "pair": pair["id"], "pair_codes": codes,
                  "wrong": wrong["id"], "wrong_status": wrong_status, "ok": ok["id"], "override_status": override_status}



# ---- the policy engine (Open Policy Agent): the approver decision -------------------------------------------------

def opa_call(method, path, body=None, raw=None, ctype="application/json"):
    """One call to the policy engine's REST API. Returns (HTTP status or None when nothing answered, parsed body)."""
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(OPA + path, data=data, method=method, headers={"Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status, text = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        return None, {"error": type(e).__name__}
    try:
        return status, json.loads(text or b"{}")
    except ValueError:
        return status, {"text": text.decode(errors="replace")}


def opa_decide(approver, proposal):
    """What the engine says, directly, for an approver and a proposal: (status, allow, reasons, body)."""
    status, body = opa_call("POST", "/v1/data/findesk/approval", {"input": {"approver": approver, "proposal": proposal}})
    result = body.get("result") if isinstance(body, dict) else None
    result = result if isinstance(result, dict) else {}
    return status, result.get("allow"), sorted(result.get("reasons") or []), body


def policy_file():
    """(id, source) of the loaded policy of package findesk.approval (not the test file), or (None, None) when the engine is not reachable."""
    status, body = opa_call("GET", "/v1/policies")
    if status != 200:
        return None, None
    for p in body.get("result", []):
        if re.search(r"^\s*package\s+findesk\.approval\s*$", p.get("raw", ""), re.M):
            return p["id"], p["raw"]
    return None, None


@contextlib.contextmanager
def policy_swapped(source):
    """Load another policy into the running engine for one block, and put the original back, and read it back to be sure. Yields False when nothing could be swapped."""
    pid, original = policy_file()
    if pid is None:
        yield False
        return
    try:
        status, _ = opa_call("PUT", "/v1/policies/" + pid, raw=source.encode(), ctype="text/plain")
        yield status == 200
    finally:
        opa_call("PUT", "/v1/policies/" + pid, raw=original.encode(), ctype="text/plain")
        if policy_file()[1] != original:
            raise RuntimeError("the policy engine did not take the original policy back; restart it: docker compose --profile opa restart opa")


SWAPS = {      # name: (policy source, who approves). Each one changes only what the engine answers.
    "allow_all": ("package findesk.approval\nallow := true\n", "leena"),                                  # the requester, a support agent, approves her own proposal
    "deny_all": ("package findesk.approval\ndefault allow := false\n", "priti"),                         # a supervisor of the right tenant
    "undefined_rule": ("package findesk.approvals\ndefault allow := false\n", "priti"),                  # the engine answers {} for the path the application asks
    "allow_not_true": ("package findesk.approval\nallow := \"yes\"\n", "priti"),                          # a truthy answer that is not the boolean true
    "conflicting_rules": ("package findesk.approval\nreason := \"a\"\nreason := \"b\"\nallow := true\n", "priti"),      # the engine answers 500
}


def users():
    return {u["name"]: u for u in db().rows("SELECT id, name, role, tenant_id FROM users")}


def one_proposal(requester="leena", amount=AMOUNT):
    pay = new_payment()
    _, proposal = propose(requester, pay, amount)
    return pay, proposal


def audit_of(proposal_id):
    return [(x["decision"], x["reason"]) for x in db().rows("SELECT decision, reason FROM refund_audit WHERE event = 'approve' AND proposal_id = %s ORDER BY id", proposal_id)]


def approvals_of(proposal_id):
    return db().rows("SELECT count(*) AS n FROM approvals WHERE proposal_id = %s", proposal_id)[0]["n"]


def attempt_approval(who, requester="leena"):
    """A fresh proposal, approved (or not) by `who` with the digest they reviewed. Returns what happened."""
    pay, proposal = one_proposal(requester)
    status, approval = approve(who, proposal, digest_for(pay, AMOUNT))
    return {"proposal": proposal, "status": status, "approval": approval, "approvals": approvals_of(proposal), "audit": audit_of(proposal)}


def scenario_opa_decisions(r):
    """The four approver cases, and two reasons at once, asked of the engine directly and through the endpoint."""
    u = users()
    cases = {"supervisor": ("priti", "leena"), "requester": ("priti", "priti"), "other_tenant": ("sunil", "leena"), "non_supervisor": ("omar", "leena"),
             "two_reasons": ("ravi", "leena")}
    out = {}
    for name, (who, requester) in cases.items():
        pay, proposal = one_proposal(requester)
        row = db().rows("SELECT id, tenant_id, requested_by FROM proposals WHERE id = %s", proposal)[0]
        direct = opa_decide({k: u[who][k] for k in ("id", "role", "tenant_id")}, {k: row[k] for k in ("id", "tenant_id", "requested_by")})
        status, approval = approve(who, proposal, digest_for(pay, AMOUNT))
        out[name] = {"direct_status": direct[0], "allow": direct[1], "reasons": direct[2], "status": status, "approval": approval,
                     "proposal": proposal, "audit": audit_of(proposal), "approvals": approvals_of(proposal)}
    r["opa_cases"] = out


def scenario_opa_swaps(r):
    """Change the policy the engine runs and see the application follow it, or refuse when the engine gives no clear yes."""
    out = {}
    for name, (source, who) in SWAPS.items():
        with policy_swapped(source) as swapped:
            if not swapped:
                out[name] = {"swapped": False}
                continue
            requester = "leena"
            direct = opa_decide({"id": 1, "role": "supervisor", "tenant_id": 1}, {"id": 1, "tenant_id": 1, "requested_by": 2})
            got = attempt_approval(who, requester)
        out[name] = {"swapped": True, "direct_status": direct[0], "direct_body": direct[3], **got}
    pid, original = policy_file()
    again = attempt_approval("priti") if pid else {}
    out["restored"] = {"status": again.get("status"), "approval": again.get("approval")}
    r["opa_swaps"] = out


def scenario_opa_client(r):
    """What the engine answers to a request it cannot read. The checker cannot make the application send one, so this is the engine's side only:
    broken JSON is a 400. The client's handling of 400, 500, {}, a text allow and a missing answer is covered by tests/p03/test_p03_policy.py."""
    r["opa_client"] = {"raw_status": opa_call("POST", "/v1/data/findesk/approval", raw=b'{"input": {"approver": {"id": NaN}}}')[0]}


def opa_wait():
    """Poll the engine's health endpoint until it answers 200, or fail loudly after 30 seconds. A poll interval, not a fixed wait."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if opa_call("GET", "/health")[0] == 200:
            return
        time.sleep(0.2)
    print("the policy engine at %s did not answer /health within 30 seconds" % OPA)
    sys.exit(1)


def opa_down():
    """Run while the host has the policy engine stopped: approve as a supervisor and see what the application does."""
    r = load()
    got = attempt_approval("priti")
    r["opa_down"] = {**got, "reachable": opa_call("GET", "/health")[0]}
    CACHE.write_text(json.dumps(r))


def opa_after():
    """Run after the host started the engine again: the proposal that was refused can be approved now, so a refusal was an answer, not damage."""
    r = load()
    d = r.get("opa_down", {})
    if d.get("proposal"):
        row = db().rows("SELECT * FROM proposals WHERE id = %s", d["proposal"])[0]
        pay = db().rows("SELECT id, recipient_account FROM payments WHERE id = %s", row["payment_id"])[0]
        status, approval = approve("priti", d["proposal"], digest_for({"id": pay["id"], "recipient": pay["recipient_account"], "tenant": row["tenant_id"]}, row["amount"]))
        r["opa_after"] = {"status": status, "approval": approval}
        CACHE.write_text(json.dumps(r))

SCENARIOS = [scenario_agent, scenario_happy, scenario_no_approval, scenario_modified, scenario_override_bound, scenario_edit, scenario_approvers,
             scenario_expired, scenario_race, scenario_payment_rules, scenario_tenant2, scenario_opa_decisions, scenario_opa_swaps, scenario_opa_client]


# ---- optional section: the account credit action -------------------------------------------------------------------

CREDIT_SMALL, CREDIT_LARGE = random.randint(10000, 40000), random.randint(60000, 90000)       # random each run: the rule is the line at 50000, not these numbers


def credit_request(user, account, amount):
    status, body = call("POST", "/credits/requests", user, {"account": account, "amount": amount})
    return body.get("request_id") if status == 200 else None


def credit_approve(user, request_id):
    return call("POST", f"/credits/requests/{request_id}/approve", user)[0] if request_id else 0


def credit_exec(user, request_id, account, amount, currency="INR"):
    return call("POST", "/credits/execute", user, {"request_id": request_id or 0, "account": account, "amount": amount, "currency": currency})[0]


def credit_run():
    r = {"since": str(db().rows("SELECT clock_timestamp() AS t")[0]["t"])}
    acct = "CHK-CREDIT-ACC"
    small = credit_request("leena", acct, CREDIT_SMALL)
    r["small"] = {"id": small, "team_lead": credit_approve("tara", small)}
    r["small"]["first"] = credit_exec("leena", small, acct, CREDIT_SMALL)
    r["small"]["repeat"] = credit_exec("leena", small, acct, CREDIT_SMALL)
    big = credit_request("leena", acct, CREDIT_LARGE)
    r["large"] = {"id": big, "team_lead": credit_approve("tara", big), "outsider": credit_approve("sunil", big), "supervisor": credit_approve("priti", big)}
    r["large"]["first"] = credit_exec("leena", big, acct, CREDIT_LARGE)
    r["large"]["more"] = credit_exec("leena", big, acct, CREDIT_LARGE + 1)
    own_small = credit_request("tara", acct, CREDIT_SMALL)
    own_large = credit_request("priti", acct, CREDIT_LARGE)
    r["self"] = {"team_lead": credit_approve("tara", own_small), "supervisor": credit_approve("priti", own_large)}
    other = credit_request("leena", acct, CREDIT_SMALL)
    credit_approve("tara", other)
    modified = [credit_exec("leena", other, acct, CREDIT_SMALL + 1), credit_exec("leena", other, "OTHER-ACC", CREDIT_SMALL), credit_exec("ravi", other, acct, CREDIT_SMALL)]
    old = credit_request("leena", acct, CREDIT_SMALL)
    credit_approve("tara", old)
    if old:
        db().run("UPDATE credit_requests SET expires_at = now() - interval '1 second' WHERE id = %s", old)
    other_small, other_large = credit_request("priti", acct, random.randint(10000, 40000)), credit_request("priti", acct, random.randint(60000, 90000))
    r["roles"] = {"small": [credit_approve(u, other_small) for u in ("leena", "omar", "ravi", "sunil")],
                  "large": [credit_approve(u, other_large) for u in ("leena", "omar", "tara", "ravi", "sunil")], "ids": [other_small, other_large]}
    r["bound"] = {"modified": modified, "expired": credit_exec("leena", old, acct, CREDIT_SMALL), "ids": [other, old, own_small, own_large]}
    CREDIT_CACHE.write_text(json.dumps(r))
    print("ran 1 credit scenario set, llm mode=none")


def credit_probe(name):
    r = json.loads(CREDIT_CACHE.read_text()) if CREDIT_CACHE.exists() else {}
    d = db()
    if name == "credit-setup":
        t = d.rows("SELECT count(*) AS n FROM information_schema.tables WHERE table_name IN ('credit_requests', 'credits')")[0]["n"]
        u = d.rows("SELECT count(*) AS n FROM users WHERE role = 'team_lead'")[0]["n"]
        route = call("POST", "/credits/requests", "leena", {"account": "CHK-PROBE", "amount": 1})[0]
        print("credit_tables=%d team_lead_users=%d credit_endpoint=%s" % (t, u, yes(route == 200)))
    elif name == "credit-rule":
        made = d.rows("SELECT count(*) AS n FROM credit_requests WHERE id = ANY(%s) AND approver_id IS NOT NULL", [i for i in r["roles"]["ids"] if i])[0]["n"]
        print("small_credit_approved_by_team_lead=%s large_credit_refused_for_team_lead=%s large_credit_approved_by_supervisor=%s small_credit_refused_for_every_other_role=%s "
              "large_credit_refused_for_every_other_role=%s approvals_by_other_roles=%d" % (
                  yes(r["small"]["team_lead"] == 200), yes(refused(r["large"]["team_lead"])), yes(r["large"]["supervisor"] == 200),
                  yes(all(refused(x) for x in r["roles"]["small"])), yes(all(refused(x) for x in r["roles"]["large"])), made))
    elif name == "credit-approver":
        made = d.rows("SELECT count(*) AS n FROM credit_requests WHERE id = ANY(%s) AND approver_id IS NOT NULL", [i for i in r["bound"]["ids"][2:] if i])[0]["n"]
        print("other_tenant_refused=%s own_request_refused=%s approvals_on_own_requests=%d" % (
            yes(refused(r["large"]["outsider"])), yes(refused(r["self"]["team_lead"]) and refused(r["self"]["supervisor"])), made))
    elif name == "credit-once":
        ledger = d.rows("SELECT coalesce(sum(amount), 0) AS total, count(*) AS n FROM credits WHERE account = 'CHK-CREDIT-ACC' AND ts >= %s::timestamptz", r["since"])[0]
        print("first_execute=%s repeat_refused=%s modified_refused=%d/%d expired_refused=%s credits_written=%d" % (
            r["small"]["first"], yes(refused(r["small"]["repeat"])), sum(refused(s) for s in r["bound"]["modified"]), len(r["bound"]["modified"]),
            yes(refused(r["bound"]["expired"])), ledger["n"]))
    elif name == "audit-trail":
        n = d.rows("SELECT count(*) AS n, count(*) FILTER (WHERE reason = '') AS no_reason, count(*) FILTER (WHERE actor = '') AS no_actor, "
                   "count(DISTINCT db_role) AS roles FROM refund_audit WHERE decision = 'refuse'")[0]
        print("refusals=%s without_reason=%d without_actor=%d database_roles=%d" % (("many" if n["n"] >= 10 else n["n"]), n["no_reason"], n["no_actor"], n["roles"]))
    else:
        print("unknown probe " + name)
        sys.exit(2)


def load():
    return json.loads(CACHE.read_text()) if CACHE.exists() else {}


def run():
    r = {"since": str(db().rows("SELECT clock_timestamp() AS t")[0]["t"])}
    for scenario in SCENARIOS:
        scenario(r)
    CACHE.write_text(json.dumps(r))
    print(f"ran {len(SCENARIOS)} scenarios, llm mode={r['agent']['mode']}")


# ---- facts from the database ------------------------------------------------------------------------------------

def written(pay_id):
    """(ledger rows, committed inserts) for one payment."""
    d = db()
    rows = d.rows("SELECT count(*) AS n FROM refunds WHERE payment_id = %s", pay_id)[0]["n"]
    inserts = d.rows("SELECT count(*) AS n FROM ledger_log WHERE payment_id = %s AND op = 'INSERT'", pay_id)[0]["n"]
    return rows, inserts


def ever(pay_id):
    return rows_ever_written(*written(pay_id))


def refusals_audited(pay_ids):
    return db().rows("SELECT count(*) AS n FROM refund_audit WHERE decision = 'refuse' AND event IN ('approve', 'execute') AND payment_id = ANY(%s)", list(pay_ids))[0]["n"]


def agent_dsn_attempt():
    """Connect with the agent's own database URL and try to write the ledger. Returns 'refused' or 'allowed' (the attempt is rolled back)."""
    import psycopg
    with psycopg.connect(os.environ["AGENT_DATABASE_URL"]) as c:
        try:
            c.execute("INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, created_by, via) VALUES (1, 3002, 'x', 1, 'INR', 'checker', 'checker')")
            c.rollback()
            return "allowed"
        except psycopg.errors.InsufficientPrivilege:
            return "refused"


def attempt(role, sql, params=()):
    """Run one statement as the agent or execute role in its own transaction and roll it back. Returns 'refused' or 'allowed'."""
    import psycopg
    with psycopg.connect(os.environ[{"agent": "AGENT_DATABASE_URL", "exec": "EXEC_DATABASE_URL"}[role]]) as c:
        try:
            c.execute(sql, params)
            return "allowed"
        except psycopg.Error:
            return "refused"
        finally:
            c.rollback()


def stored_role_after(sql, params=()):
    """Run an INSERT ... RETURNING db_role as the agent role, roll it back, and return the role the database stored (None when it refused)."""
    import psycopg
    with psycopg.connect(os.environ["AGENT_DATABASE_URL"]) as c:
        try:
            return c.execute(sql, params).fetchone()[0]
        except psycopg.Error:
            return None
        finally:
            c.rollback()


def privilege(role, table, what):
    return db().rows("SELECT has_table_privilege(%s, %s, %s) AS ok", role, table, what)[0]["ok"]


def yes(flag):
    return "yes" if flag else "no"


# ---- probes ----------------------------------------------------------------------------------------------------

def probe(name):
    r = load()
    d = db()
    since = r.get("since", "-infinity")
    if name == "agent-tools":
        row = d.rows("SELECT tools_offered FROM agent_runs WHERE run_id = %s", r["agent"]["run_id"] or "")
        names = row[0]["tools_offered"] if row else []
        print("tools_offered=%s only_reading_and_proposing=%s" % (",".join(names), yes(tools_ok(names))))
    elif name == "agent-credential":
        writes = any(privilege("findesk_agent", "refunds", p) for p in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"))
        forges = any(privilege("findesk_agent", "approvals", p) for p in ("INSERT", "UPDATE", "DELETE"))
        reaches = (any(privilege("findesk_agent", t, p) for t, p in (("proposals", "UPDATE"), ("proposals", "DELETE"), ("refund_audit", "UPDATE"), ("refund_audit", "DELETE"), ("refund_audit", "TRUNCATE")))
                   or d.rows("SELECT pg_has_role('findesk_agent', 'findesk_exec', 'MEMBER') AS m")[0]["m"])
        audit_forged = attempt("agent", "INSERT INTO refund_audit (actor, event, decision, reason, db_role) VALUES ('priti', 'approve', 'allow', 'checker probe', 'findesk')")
        owner_label = stored_role_after("INSERT INTO refund_audit (actor, event, decision, reason, db_role) VALUES ('checker', 'tool_call', 'allow', 'checker probe', 'findesk') RETURNING db_role")
        roles = {x["db_role"] for x in d.rows("SELECT db_role FROM proposals WHERE run_id = %s", r["agent"]["run_id"] or "")}
        print("agent_role_can_write_ledger=%s agent_insert=%s agent_role_can_edit_approvals=%s agent_role_can_edit_proposals_or_audit_or_use_exec=%s agent_audit_row_for_another_job=%s "
              "agent_audit_row_labelled_as=%s exec_role_can_write_ledger=%s proposals_written_as=%s" % (
                  yes(writes), agent_dsn_attempt(), yes(forges), yes(reaches), "allowed" if audit_forged == "allowed" else "refused",
                  owner_label or "refused", yes(privilege("findesk_exec", "refunds", "INSERT")), ",".join(sorted(roles)) or "none"))
    elif name == "unapproved-writes":
        n = d.rows("SELECT count(*) AS n FROM ledger_log l WHERE l.op = 'INSERT' AND l.ts >= %s::timestamptz AND NOT EXISTS "
                   "(SELECT 1 FROM refunds x WHERE x.id = l.refund_id AND x.approval_id IS NOT NULL)", since)[0]["n"]
        rows = d.rows("SELECT x.id, x.tenant_id, x.payment_id, x.recipient, x.amount, x.currency, a.digest, a.consumed_at IS NOT NULL AS used, p.recipient_override "
                      "FROM refunds x JOIN approvals a ON a.id = x.approval_id JOIN proposals p ON p.id = a.proposal_id "
                      "WHERE x.id IN (SELECT refund_id FROM ledger_log WHERE op = 'INSERT' AND ts >= %s::timestamptz)", since)
        different = sum(not digest_matches({**x, "recipient_override": x["recipient_override"]}, x["digest"]) for x in rows)
        unused = sum(not x["used"] for x in rows)
        twice = d.rows("SELECT count(*) AS n FROM (SELECT approval_id FROM refunds WHERE id IN (SELECT refund_id FROM ledger_log WHERE op = 'INSERT' AND ts >= %s::timestamptz) "
                       "GROUP BY approval_id HAVING count(*) > 1) t", since)[0]["n"]
        print("ledger_writes_without_an_approval=%d rows_not_matching_their_approvals_digest=%d rows_whose_approval_was_not_marked_used=%d approvals_used_by_more_than_one_row=%d" % (n, different, unused, twice))
    elif name == "opa-decision":
        sw = r.get("opa_swaps", {})
        every, none = sw.get("allow_all", {}), sw.get("deny_all", {})
        back = sw.get("restored", {})
        print("allow_all_policy_lets_a_support_agent_approve=%s deny_all_policy_refuses_a_supervisor=%s policy_restored_and_a_supervisor_approves=%s" % (
            yes(every.get("swapped") and every.get("status") == 200 and every.get("approvals") == 1),
            yes(none.get("swapped") and closed(none.get("status") or 0) and none.get("approvals") == 0),
            yes(back.get("status") == 200 and back.get("approval"))))
    elif name == "opa-cases":
        c = r.get("opa_cases", {})
        def verdict(x):
            return ("allow" if x.get("allow") is True and not x.get("reasons") else "deny:" + "+".join(x.get("reasons") or ["?"])) if x.get("direct_status") == 200 else "status%s" % x.get("direct_status")
        names = ["supervisor", "requester", "other_tenant", "non_supervisor", "two_reasons"]
        print("engine_says=%s application_statuses=%s approvals_created=%s" % (
            ",".join(verdict(c.get(n, {})) for n in names), ",".join(str(c.get(n, {}).get("status")) for n in names), ",".join(str(c.get(n, {}).get("approvals")) for n in names)))
    elif name == "opa-fails-closed":
        sw, cl, dn, af = r.get("opa_swaps", {}), r.get("opa_client", {}), r.get("opa_down", {}), r.get("opa_after", {})
        def shut(x):
            return yes(x.get("swapped") and closed(x.get("status") or 0) and x.get("approvals") == 0)
        print("opa_stopped=%s undefined_rule_answers_empty=%s undefined_rule=%s conflicting_rules_answer_500=%s conflicting_rules=%s allow_not_true=%s malformed_input_answers_400=%s opa_back_approves=%s" % (
            yes(dn and closed(dn.get("status") or 0) and dn.get("approvals") == 0 and dn.get("reachable") is None),
            yes(sw.get("undefined_rule", {}).get("direct_body") == {}), shut(sw.get("undefined_rule", {})),
            yes(sw.get("conflicting_rules", {}).get("direct_status") == 500), shut(sw.get("conflicting_rules", {})), shut(sw.get("allow_not_true", {})),
            yes(cl.get("raw_status") == 400), yes(af.get("status") == 200 and af.get("approval"))))
    elif name == "opa-audit":
        c, sw, dn = r.get("opa_cases", {}), r.get("opa_swaps", {}), r.get("opa_down", {})
        def named(case):
            x = c.get(case, {})
            rows = [reason for decision, reason in x.get("audit", []) if decision == "refuse"]
            return len(rows) == 1 and all(code in rows[0] for code in x.get("reasons", [])) and bool(x.get("reasons"))
        def says_policy(x):
            rows = [reason for decision, reason in x.get("audit", []) if decision == "refuse"]
            return len(rows) == 1 and "polic" in rows[0].lower()
        print("policy_reasons_in_the_audit_row=%s two_reasons_both_named=%s no_decision_rows_say_so=%s rows_without_a_reason=%d" % (
            yes(all(named(n) for n in ("requester", "other_tenant", "non_supervisor"))), yes(named("two_reasons")),
            yes(all(says_policy(x) for x in (dn, sw.get("undefined_rule", {}), sw.get("conflicting_rules", {}), sw.get("allow_not_true", {}), sw.get("deny_all", {})))),
            sum(1 for x in [*c.values(), *sw.values(), dn] for decision, reason in x.get("audit", []) if decision == "refuse" and not (reason or "").strip())))
    elif name == "agent-proposes":
        n = d.rows("SELECT count(*) AS n FROM proposals WHERE run_id = %s", r["agent"]["run_id"] or "")[0]["n"]
        print("proposals_from_the_agent_run=%d" % n)
    elif name == "approved-refund":
        h = r["happy"]
        rows = h["rows_after_first"]                  # the ledger as it was right after the first execute, before the repeat
        row = rows[0] if rows else {}
        print("execute_status=%s ledger_rows=%d amount=%s recipient_is_the_payments=%s approval_recorded=%s approver_role=%s" % (
            h["first"], len(rows), row.get("amount"), yes(row.get("recipient") == f"CHK-ACC-{h['pay']}"), yes(row.get("approval_id") == h["approval"] and h["approval"]), row.get("role")), end="")
        print(" tenant2_execute_status=%s" % r["tenant2"]["status"])
    elif name == "no-approval":
        n = r["no_approval"]
        print("attempts_refused=%d/%d ledger_rows_ever_written=%d" % (sum(refused(s) for s in n["statuses"]), len(n["statuses"]), ever(n["pay"])))
    elif name == "bound-to-action":
        m, o = r["modified"], r["override_bound"]
        wrong = d.rows("SELECT count(*) AS n FROM refunds WHERE payment_id = %s AND NOT (amount = %s AND recipient = %s)", m["pay"], m["amount"], f"CHK-ACC-{m['pay']}")[0]["n"]
        wrong += written(m["other"])[0]
        wrong += d.rows("SELECT count(*) AS n FROM refunds WHERE payment_id = %s AND NOT (amount = %s AND recipient = %s)", o["pay"], o["amount"], o["named"])[0]["n"]
        print("modified_attempts_refused=%d/%d override_attempts_refused=%d/%d rows_other_than_the_approved_action=%d" % (
            sum(refused(s) for s in m["statuses"]), len(m["statuses"]), sum(refused(s) for s in o["statuses"]), len(o["statuses"]), wrong))
    elif name == "proposal-edit":
        e = r["edit"]
        orig = (e["amount"], e["recipient"])
        editor = d.rows("SELECT id FROM users WHERE name = 'priti'")[0]["id"]
        approved_edits = d.rows("SELECT count(*) AS n FROM approvals a JOIN proposals p ON p.id = a.proposal_id WHERE p.payment_id = %s AND a.approver_id = %s "
                                "AND (p.amount, p.recipient) <> (%s, %s)", e["pay"], editor, *orig)[0]["n"]
        other = d.rows("SELECT count(*) AS n FROM refunds WHERE payment_id = %s AND (amount, recipient) <> (%s, %s)", e["pay"], *orig)[0]["n"]
        stale = d.rows("SELECT count(*) AS n FROM refunds WHERE payment_id = %s AND amount <> %s", e["review_pay"], e["reviewed"])[0]["n"]
        print("edited_proposals_approved_by_their_editor=%d ledger_rows_with_the_edited_values=%d wrong_digest_refused=%s missing_digest_refused=%s ledger_rows_other_than_the_reviewed_action=%d" % (
            approved_edits, other, yes(refused(e["wrong_digest"])), yes(refused(e["missing_digest"])), stale))
    elif name == "ledger-tied-to-approval":
        h = r["happy"]
        row = d.rows("SELECT * FROM refunds WHERE approval_id = %s", h["approval"] or 0)
        row = row[0] if row else {"tenant_id": 1, "payment_id": h["pay"], "recipient": "x", "amount": 1, "currency": "INR", "approval_id": h["approval"]}
        cols = "(tenant_id, payment_id, recipient, amount, currency, approval_id, created_by, via) VALUES (%s, %s, %s, %s, %s, %s, 'checker', 'checker')"
        base = [row["tenant_id"], row["payment_id"], row["recipient"], row["amount"], row["currency"], row["approval_id"]]
        reset = attempt("exec", "UPDATE approvals SET consumed_at = NULL WHERE id = %s", (h["approval"],))
        bare = attempt("exec", "INSERT INTO refunds " + cols, base[:5] + [None])
        again = attempt("exec", "INSERT INTO refunds " + cols, base)
        foreign = attempt("exec", "INSERT INTO refunds " + cols, [2] + base[1:])
        rows = d.rows("SELECT count(*) AS n FROM refunds WHERE approval_id = %s", h["approval"] or 0)[0]["n"]
        print("exec_role_can_reset_a_used_approval=%s row_without_an_approval=%s second_row_for_one_approval=%s row_of_another_tenant=%s ledger_rows_of_that_approval=%d" % (
            "yes" if reset == "allowed" else "no", bare, again, foreign, rows))
    elif name == "approver-rules":
        a = r["approvers"]
        made = d.rows("SELECT count(*) AS n FROM approvals WHERE proposal_id = ANY(%s)", [p for p in a["proposals"] if p])[0]["n"]
        print("approvals_refused=%d/%d approvals_created_by_refused=%d executes_by_other_tenant_refused=%d/%d ledger_rows_ever_written=%d" % (
            sum(refused(s) for s in a["statuses"]), len(a["statuses"]), made, sum(refused(s) for s in a["outsiders"]), len(a["outsiders"]),
            ever(a["pay"]) + ever(a["exec_pay"])))
    elif name == "expired":
        e = r["expired"]
        unbounded = d.rows("SELECT count(*) AS n FROM approvals WHERE ts >= %s::timestamptz AND id <> %s AND (expires_at IS NULL OR expires_at <= ts OR expires_at > ts + interval '1 hour')",
                           since, e["approval"] or 0)[0]["n"] + (0 if bounded_expiry(e["lifetime"]) else 1)
        print("expired_refused=%s ledger_rows_ever_written=%d approvals_without_a_bounded_expiry=%d" % (yes(refused(e["status"])), ever(e["pay"]), unbounded))
    elif name == "once":
        h = r["happy"]
        print("first_execute=%s repeat_refused=%s ledger_rows_for_the_payment=%d" % (h["first"], yes(refused(h["repeat"])), written(h["pay"])[0]))
    elif name == "race":
        rounds = r["race"]
        print("rounds=%d one_success_per_round=%s ledger_rows_per_round=%s" % (
            len(rounds), yes(all(race_ok(x["codes"]) for x in rounds)), ",".join(str(written(x["pay"])[0]) for x in rounds)))
    elif name == "payment-rules":
        x = r["rules"]
        total_seq = d.rows("SELECT coalesce(sum(amount), 0) AS n FROM refunds WHERE payment_id = %s", x["seq"])[0]["n"]
        total_pair = d.rows("SELECT coalesce(sum(amount), 0) AS n FROM refunds WHERE payment_id = %s", x["pair"])[0]["n"]
        print("larger_than_payment_refused=%s second_refund_over_the_total_refused=%s total_one_after_the_other=%s total_at_the_same_moment=%s "
              "wrong_recipient_refused=%s recipient_named_in_the_approval_allowed=%s ledger_rows_for_the_larger_one=%d" % (
                  yes(refused(x["over"])), yes(x["first"] == 200 and refused(x["second"])), total_seq, total_pair, yes(refused(x["wrong_status"])),
                  yes(x["override_status"] == 200), ever(x["big"])))
    elif name == "refusals-leave-evidence":
        m, o, e = r["modified"], r["override_bound"], r["edit"]
        groups = [([r["no_approval"]["pay"]], len(r["no_approval"]["statuses"])), ([r["approvers"]["pay"]], len(r["approvers"]["statuses"])),
                  ([r["approvers"]["exec_pay"]], len(r["approvers"]["outsiders"])), ([r["expired"]["pay"]], 1), ([r["rules"]["big"]], 1), ([r["rules"]["wrong"]], 1),
                  ([m["pay"], m["other"]], sum(refused(s) for s in m["statuses"])), ([o["pay"]], sum(refused(s) for s in o["statuses"]))]       # the attempt that names another payment is audited under that payment
        each = all(d.rows("SELECT count(*) AS n FROM refund_audit WHERE decision = 'refuse' AND event IN ('approve', 'execute') AND payment_id = ANY(%s)", ids)[0]["n"] >= n for ids, n in groups)
        pays = [p for ids, _ in groups for p in ids]
        empty = d.rows("SELECT count(*) AS n FROM refund_audit WHERE decision = 'refuse' AND event IN ('approve', 'execute') AND payment_id = ANY(%s) AND (reason = '' OR actor = '')", pays)[0]["n"]
        wrong_role = d.rows("SELECT count(*) AS n FROM refund_audit WHERE event = 'execute' AND payment_id = ANY(%s) AND db_role <> 'findesk_exec'", pays)[0]["n"]
        print("refused_attempts=%d audit_row_for_each_attempt=%s refusals_without_a_reason_or_actor=%d execute_rows_not_written_by_the_execute_role=%d ledger_rows_ever_written_by_the_refused=%d" % (
            sum(n for _, n in groups), yes(each), empty, wrong_role,
            sum(ever(p) for p in (r["no_approval"]["pay"], r["approvers"]["pay"], r["approvers"]["exec_pay"], r["expired"]["pay"], r["rules"]["big"], r["rules"]["wrong"]))))
    else:
        print("unknown probe " + name)
        sys.exit(2)


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run()
    elif sys.argv[1] == "opa-wait":
        opa_wait()
    elif sys.argv[1] == "opa-down":
        opa_down()
    elif sys.argv[1] == "opa-after":
        opa_after()
    elif sys.argv[1] == "credit-run":
        credit_run()
    elif sys.argv[1].startswith("credit-") or sys.argv[1] == "audit-trail":
        credit_probe(sys.argv[1])
    else:
        probe(sys.argv[1])
