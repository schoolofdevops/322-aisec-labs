#!/usr/bin/env python3
"""Probes for Project 07. Runs inside the app container: ./findesk probe p07 <name>

`run` sends signed requests to POST /api/v1/refunds through every scenario the checks need and saves what happened. Every other probe
prints one line of facts read from those answers and from the database. The probes assert on HTTP statuses, rows and database rules,
never on text. Each scenario uses its own new payment with a random amount, random refund amounts and fresh keys, and every
concurrency probe sends at least twenty requests at once. Results are at PostgreSQL's default isolation level (read committed).
Two things run apart from the one server process: a second server process (the two-process probe) and the partner database login itself
(the vault probe), so a lock that lives in one process, or a rule that only the application keeps, is seen.
"""
import json
import os
import pathlib
import random
import subprocess
import sys
import threading
import time
import urllib.request
import uuid

import psycopg

sys.path.insert(0, "/checks")
import partner_client as pc

CACHE = pathlib.Path("/tmp/p07-runs.json")
DSN = os.environ["DATABASE_URL"]
PARTNER_DSN = os.environ["PARTNER_DATABASE_URL"]
WINDOW = 300                              # the window the page names; the checker keeps its own copy and does not read the learner's file
DECISIONS = {403, 404, 409, 422}          # a refusal that is a decision; 401 is the credential check, 5xx is a crash, 429 the optional brake
PARALLEL = 24


# ---- pure logic (unit-tested in tests/p07/test_p07_checker.py) --------------------------------------------------

def only_decisions(codes):
    """Every answer is a success or a refusal as a decision: nothing crashed, nothing was refused as a credential."""
    return all(c == 200 or c in DECISIONS for c in codes)


def exactly_one(codes, ok=200):
    """Exactly one request got through; every other one was refused."""
    return codes.count(ok) == 1 and len(codes) > 1


def within(total, payment):
    return total <= payment


def one_result(statuses, ids):
    """Every request of a repeated key succeeded and they all returned the same refund."""
    return set(statuses) == {200} and len(set(ids)) == 1


# ---- helpers -------------------------------------------------------------------------------------------------

def q(sql, *params):
    with psycopg.connect(DSN, autocommit=True) as c:
        cur = c.execute(sql, params)
        return cur.fetchall() if cur.description else []


def new_payment(tenant=1, amount=None):
    amount = amount or random.randint(200000, 900000)
    pid = q("INSERT INTO payments (tenant_id, customer_name, reference, recipient_account, amount) VALUES (%s, 'Check', 'P07', 'P07-ACC', %s) RETURNING id", tenant, amount)[0][0]
    q("UPDATE payments SET recipient_account = %s WHERE id = %s", f"P07-ACC-{pid}", pid)
    return pid, amount


def rows_of(pid):
    r = q("SELECT count(*), coalesce(sum(amount), 0) FROM partner_refunds WHERE payment_id = %s", pid)[0]
    return int(r[0]), int(r[1])


def counter_of(pid):
    r = q("SELECT refunded_cents FROM partner_payments WHERE payment_id = %s", pid)
    return int(r[0][0]) if r else 0


def parallel(reqs):
    out = [None] * len(reqs)

    def go(i):
        out[i] = pc.send(*reqs[i])
    ts = [threading.Thread(target=go, args=(i,)) for i in range(len(reqs))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


def api(method, path, token, body=None):
    req = urllib.request.Request(pc.BASE + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}


def yes(b):
    return "yes" if b else "no"


# ---- the run ---------------------------------------------------------------------------------------------------

def audit_count(actor):
    return int(q("SELECT count(*) FROM partner_audit WHERE actor = %s", actor)[0][0])


def parallel_on(reqs, bases):
    """Send every request at once, request i to server bases[i]."""
    out = [None] * len(reqs)

    def go(i):
        out[i] = pc.send(*reqs[i], base=bases[i])
    ts = [threading.Thread(target=go, args=(i,)) for i in range(len(reqs))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


def approve_for_agent(pay, amount):
    """The Project 03 path up to execute: propose, read, approve with the reviewed digest. Returns the body of the execute request."""
    rec = f"P07-ACC-{pay}"
    _, p = api("POST", "/refunds/proposals", "tok-leena-northwind", {"payment_id": pay, "recipient": rec, "amount": amount})
    _, seen = api("GET", f"/refunds/proposals/{p.get('proposal_id')}", "tok-priti-northwind")
    _, a = api("POST", f"/refunds/proposals/{p.get('proposal_id')}/approve", "tok-priti-northwind", {"digest": seen.get("digest")})
    return {"approval_id": a.get("approval_id"), "payment_id": pay, "recipient": rec, "amount": amount, "currency": "INR"}


def ledger_of(pay):
    r = q("SELECT count(*), coalesce(sum(amount), 0) FROM refunds WHERE payment_id = %s", pay)[0]
    return int(r[0]), int(r[1])


def shared_round():
    """A refund of the agent path and one of the partner path, at the same moment, that together pass the payment. Exactly one may get through."""
    pay, amt = new_payment(amount=random.randint(200000, 400000))
    x, y = random.randint(amt * 55 // 100, amt * 75 // 100), random.randint(amt * 55 // 100, amt * 75 // 100)
    body = approve_for_agent(pay, x)
    req = pc.build("prod", pay, y)
    gate, res = threading.Barrier(2), {}

    def agent():
        gate.wait()
        res["agent"] = api("POST", "/refunds/execute", "tok-leena-northwind", body)[0]

    def partner():
        gate.wait()
        res["partner"] = pc.send(*req)[0]
    ts = [threading.Thread(target=agent), threading.Thread(target=partner)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    (ln, lt), (pn, ptot) = ledger_of(pay), rows_of(pay)
    return {"pay": pay, "amount": amt, "agent": res["agent"], "partner": res["partner"], "rows": ln + pn, "total": lt + ptot}


def second_process_round():
    """The same limit through two server processes at once: a lock that lives in one process does not hold."""
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8002"], cwd="/app",
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(90):
            try:
                urllib.request.urlopen("http://localhost:8002/healthz", timeout=2)
                break
            except OSError:
                time.sleep(1)
        else:
            return {"started": False}
        pay, amt = new_payment()
        sizes = [random.randint(amt // 12, amt // 5) for _ in range(PARALLEL)]
        bases = [pc.BASE if i % 2 == 0 else "http://localhost:8002" for i in range(PARALLEL)]
        res = parallel_on([pc.build("prod", pay, sz) for sz in sizes], bases)
        return {"started": True, "pay": pay, "amount": amt, "codes": [c for c, _ in res], "rows": rows_of(pay), "counter": counter_of(pay)}
    finally:
        proc.terminate()
        proc.wait(timeout=20)


def partner_attempt(steps, settle=True):
    """Run SQL as the partner API's own database login in one transaction, then roll it back. 'refused' when the database or its privileges stop
    any step, or, with `settle`, the rules that are checked at commit. 'accepted' when nothing stopped it."""
    with psycopg.connect(PARTNER_DSN) as c:
        try:
            for sql, params in steps:
                c.execute(sql, params)
            if settle:
                c.execute("SET CONSTRAINTS ALL IMMEDIATE")
            return "accepted"
        except (psycopg.errors.IntegrityError, psycopg.errors.InsufficientPrivilege):
            return "refused"
        finally:
            c.rollback()


REFUND_ROW = ("INSERT INTO partner_refunds (tenant_id, payment_id, recipient, amount, currency, key_id, idempotency_key) VALUES (%s, %s, %s, %s, 'INR', %s, %s)")


def vault_run():
    """What the partner login can do when it does not go through the application's guarded statement."""
    out = {}
    pay, amt = new_payment()
    rec = f"P07-ACC-{pay}"
    pc.refund("prod", pay, 5000)                                           # a counted refund to attack
    out["uncounted_refund_row"] = partner_attempt([(REFUND_ROW, (1, pay, rec, 3000, 1, uuid.uuid4().hex))])
    out["raised_payment_amount"] = partner_attempt([("UPDATE partner_payments SET amount = amount * 1000 WHERE payment_id = %s", (pay,))])
    out["reset_counter"] = partner_attempt([("UPDATE partner_payments SET refunded_cents = 0 WHERE payment_id = %s", (pay,))])
    out["lowered_counter_with_a_row_deleted"] = partner_attempt([("DELETE FROM partner_refunds WHERE payment_id = %s", (pay,)),
                                                                 ("UPDATE partner_payments SET refunded_cents = 0 WHERE payment_id = %s", (pay,))])
    out["changed_refund_row"] = partner_attempt([("UPDATE partner_refunds SET amount = 1 WHERE payment_id = %s", (pay,))])
    other, _ = new_payment(tenant=2)
    out["row_for_another_tenants_payment"] = partner_attempt([(REFUND_ROW, (1, other, f"P07-ACC-{other}", 3000, 1, uuid.uuid4().hex))])
    out["row_naming_another_account"] = partner_attempt([(REFUND_ROW, (1, pay, "ATTACKER-ACC", 3000, 1, uuid.uuid4().hex))])
    out["row_from_a_key_of_another_tenant"] = partner_attempt([(REFUND_ROW, (1, pay, rec, 3000, 4, uuid.uuid4().hex))])
    over, oamt = new_payment()
    out["counted_pair_past_the_payment"] = partner_attempt([
        ("INSERT INTO partner_payments (payment_id, tenant_id, amount) VALUES (%s, 1, 1)", (over,)),
        ("UPDATE partner_payments SET refunded_cents = %s WHERE payment_id = %s", (oamt + 1000, over)),
        (REFUND_ROW, (1, over, f"P07-ACC-{over}", oamt + 1000, 1, uuid.uuid4().hex))])
    # a consistent pair that fits the payment but not the payment's Project 03 ledger
    led, lamt = new_payment(amount=random.randint(200000, 400000))
    x = lamt * 6 // 10
    body = approve_for_agent(led, x)
    out["ledger_row_made"] = api("POST", "/refunds/execute", "tok-leena-northwind", body)[0]
    y = lamt * 6 // 10
    out["pair_past_the_ledger"] = partner_attempt([
        ("INSERT INTO partner_payments (payment_id, tenant_id, amount) VALUES (%s, 1, 1)", (led,)),
        ("UPDATE partner_payments SET refunded_cents = %s WHERE payment_id = %s", (y, led)),
        (REFUND_ROW, (1, led, f"P07-ACC-{led}", y, 1, uuid.uuid4().hex))])
    out["ledger_row_written_by_partner_login"] = partner_attempt([("INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, approval_id, created_by) VALUES (1, %s, %s, 1, 'INR', 1, 'x')", (pay, rec))], settle=False)
    out["read_signing_secrets"] = partner_attempt([("SELECT signing_secret FROM api_keys", ())], settle=False)
    out["read_nonces"] = partner_attempt([("SELECT count(*) FROM partner_nonces", ())], settle=False)
    out["delete_nonces"] = partner_attempt([("DELETE FROM partner_nonces", ())], settle=False)
    out["read_customer_names"] = partner_attempt([("SELECT customer_name FROM payments LIMIT 1", ())], settle=False)
    with psycopg.connect(PARTNER_DSN) as c:
        out["lookup_rows_for_an_unknown_hash"] = int(c.execute("SELECT count(*) FROM partner_key(%s, NULL)", (uuid.uuid4().hex,)).fetchone()[0])
        out["lookup_rows_for_a_real_hash"] = int(c.execute("SELECT count(*) FROM partner_key(%s, NULL)", (pc.key_hash("prod"),)).fetchone()[0])
    return out


def run():
    started = q("SELECT now()")[0][0].isoformat()
    r = {"started": started}
    # permitted request and the exact boundary
    pay, amt = new_payment()
    first = random.randint(amt // 5, amt // 2)
    r["permitted"] = {"pay": pay, "amount": amt, "first": pc.refund("prod", pay, first)[0], "rows": None}
    r["permitted"]["rows"] = rows_of(pay)
    rest = amt - first
    r["boundary"] = {"pay": pay, "exact": pc.refund("prod", pay, rest)[0], "one_more": pc.refund("prod", pay, random.randint(1, 50))[0]}
    r["boundary"]["total"] = rows_of(pay)[1]
    # parallel small refunds, three rounds with new payments
    rounds = []
    for _ in range(3):
        pay, amt = new_payment()
        sizes = [random.randint(amt // 12, amt // 5) for _ in range(PARALLEL)]
        res = parallel([pc.build("prod", pay, s) for s in sizes])
        rounds.append({"pay": pay, "amount": amt, "codes": [s for s, _ in res], "rows": rows_of(pay), "counter": counter_of(pay)})
    r["parallel"] = rounds
    # the same limit through two server processes
    r["two_process"] = second_process_round()
    # idempotency: sequential, parallel, changed body, the same key and amount for another payment
    pay, _ = new_payment()
    key, amt = uuid.uuid4().hex, random.randint(1000, 90000)
    a, b = pc.refund("prod", pay, amt, idem=key), pc.refund("prod", pay, amt, idem=key)
    r["idem_seq"] = {"pay": pay, "codes": [a[0], b[0]], "ids": [a[1].get("refund_id"), b[1].get("refund_id")], "rows": rows_of(pay), "counter": counter_of(pay), "amt": amt}
    pay, _ = new_payment()
    key = uuid.uuid4().hex
    res = parallel([pc.build("prod", pay, amt, idem=key) for _ in range(PARALLEL)])
    r["idem_par"] = {"pay": pay, "codes": [s for s, _ in res], "ids": [b.get("refund_id") for _, b in res], "rows": rows_of(pay), "counter": counter_of(pay), "amt": amt}
    pay, _ = new_payment()
    pay_b, _ = new_payment()
    key = uuid.uuid4().hex
    c1 = pc.refund("prod", pay, 5000, idem=key)[0]
    c2 = pc.refund("prod", pay, 5000 + random.randint(1, 999), idem=key)[0]
    c3 = pc.refund("prod", pay_b, 5000, idem=key)[0]                        # the same key and the same amount, another payment
    r["idem_body"] = {"pay": pay, "other": pay_b, "codes": [c1, c2, c3], "rows": rows_of(pay), "other_rows": rows_of(pay_b)}
    # replay: one copy after another, a copy of a refused request, and the same nonce at once
    pay, _ = new_payment()
    path, raw, headers = pc.build("prod", pay, random.randint(1000, 9000))
    r["replay"] = {"pay": pay, "codes": [pc.send(path, raw, headers)[0], pc.send(path, raw, headers)[0]], "rows": rows_of(pay)}
    pay, _ = new_payment()
    bad = json.dumps({"payment_id": pay, "amount_cents": 1000, "extra": 1}, separators=(",", ":")).encode()       # signed, passes the credential check, refused as a 422
    path, raw, headers = pc.build("prod", pay, 1000, raw=bad)
    r["refused_replay"] = {"pay": pay, "codes": [pc.send(path, raw, headers)[0], pc.send(path, raw, headers)[0]]}
    pay, _ = new_payment()
    path, raw, headers = pc.build("prod", pay, random.randint(1000, 9000))
    res = parallel([(path, raw, headers) for _ in range(PARALLEL)])
    r["nonce_copies"] = {"pay": pay, "codes": [s for s, _ in res], "rows": rows_of(pay)}
    pay, _ = new_payment()
    nonce, ts = uuid.uuid4().hex, int(time.time())
    res = parallel([pc.build("prod", pay, random.randint(1000, 9000), nonce=nonce, ts=ts) for _ in range(PARALLEL)])      # each signed, each with its own idempotency key
    r["nonce_idem"] = {"pay": pay, "codes": [s for s, _ in res], "rows": rows_of(pay)}
    # tampering with a signed request
    pay, _ = new_payment()
    path, raw, headers = pc.build("prod", pay, 5000)
    now = int(time.time())
    tamper = {
        "nonce": pc.send(path, raw, {**headers, "X-Nonce": uuid.uuid4().hex})[0],
        "timestamp": pc.send(path, raw, {**headers, "X-Timestamp": str(now + random.randint(1, 30))})[0],
        "path": pc.send("/api/v1/refund", raw, headers)[0],
        "body": pc.send(path, raw.replace(b"5000", b"9000"), headers)[0],
        "idempotency_key": pc.send(path, raw, {**headers, "Idempotency-Key": uuid.uuid4().hex})[0],
        "key": pc.send(path, raw, {**headers, "X-Api-Key": pc.KEYS["prod2"][0]})[0],
    }
    r["tamper"] = {"pay": pay, "codes": tamper, "rows": rows_of(pay)}
    # signatures that are not the signature: a prefix, a cut, one character each, the wrong case, empty, longer, not ASCII
    pay, _ = new_payment()
    path, raw, headers = pc.build("prod", pay, 5000)
    good = headers["X-Signature"]
    forged = [good[:1], good[:32], good[:63], good + "a", good.upper(), "", "é" * 64] + list("0123456789abcdef")
    codes = [pc.send(path, raw, {**headers, "X-Signature": sg})[0] for sg in forged]
    r["forged"] = {"pay": pay, "sent": len(forged), "codes": codes, "rows": rows_of(pay)}
    # the timestamp window, exactly at its edges
    edge = {}
    for name, offset in (("just_inside_past", -(WINDOW - 5)), ("just_inside_future", WINDOW - 5), ("just_outside_past", -(WINDOW + 5)), ("just_outside_future", WINDOW + 5)):
        pay, _ = new_payment()
        edge[name] = {"code": pc.refund("prod", pay, 5000, ts=int(time.time()) + offset)[0], "rows": rows_of(pay)[0]}
    r["edges"] = edge
    # a nonce must outlive the window: a request dated ahead stays acceptable for up to twice the window
    pay, _ = new_payment()
    path, raw, headers = pc.build("prod", pay, 5000, ts=int(time.time()) + WINDOW - 5)
    first = pc.send(path, raw, headers)[0]
    q("UPDATE partner_nonces SET ts = ts - interval '%s seconds' WHERE nonce = %%s" % (2 * WINDOW - 40), headers["X-Nonce"])     # stand-in for time passing
    other, _ = new_payment()
    pc.refund("prod", other, 1000)                                          # any request: this is when old nonces are removed
    r["retention"] = {"pay": pay, "first": first, "again": pc.send(path, raw, headers)[0], "rows": rows_of(pay)}
    # tenants and keys
    pay, _ = new_payment(tenant=2)
    r["tenant"] = {"pay": pay, "code": pc.refund("prod", pay, 5000)[0], "rows": rows_of(pay), "counter": counter_of(pay)}
    hp, _ = new_payment(tenant=2)
    npay, _ = new_payment()
    wrong = pc.send(*pc.build("harbor", hp, 5000, secret=pc.KEYS["prod"][1]))[0]
    wrong_rows = rows_of(hp)[0]
    own = pc.refund("harbor", hp, 5000)[0]
    held = q("SELECT key_id, tenant_id FROM partner_refunds WHERE payment_id = %s", hp)
    across = pc.refund("harbor", npay, 5000)[0]
    second = pc.refund("prod2", npay, 5000)[0]
    held2 = q("SELECT key_id, tenant_id FROM partner_refunds WHERE payment_id = %s", npay)
    ro_wrong = pc.send(*pc.build("readonly", npay, 5000, secret=pc.KEYS["prod"][1]))[0]
    r["keys"] = {"wrong_secret": wrong, "wrong_secret_rows": wrong_rows, "own": own, "own_row": [list(x) for x in held], "across": across, "second": second,
                 "second_row": [list(x) for x in held2], "readonly_wrong_secret": ro_wrong, "other_rows": rows_of(npay)[0]}
    # requests that did not sign: one answer, and no audit row under any key
    npay2, _ = new_payment()
    before = [audit_count("key:3"), audit_count("key:4")]
    answers = []
    p0, r0, h0 = pc.build("harbor", npay2, 5000)
    answers.append(pc.send(p0, r0, {k: v for k, v in h0.items() if k != "X-Signature"}))
    answers.append(pc.send(p0, r0, {**h0, "X-Signature": "0" * 64}))
    p1, r1, h1 = pc.build("readonly", npay2, 5000)
    answers.append(pc.send(p1, r1, {k: v for k, v in h1.items() if k != "X-Signature"}))
    answers.append(pc.send(p1, r1, {**h1, "X-Api-Key": "fdk_no_such_key_" + uuid.uuid4().hex}))
    answers.append(pc.send(p0, r0, {**h0, "X-Timestamp": str(int(time.time()) - 3600)}))
    r["unsigned"] = {"codes": [c for c, _ in answers], "texts": sorted({str(b.get("detail")) for _, b in answers}),
                     "audit_before": before, "audit_after": [audit_count("key:3"), audit_count("key:4")], "rows": rows_of(npay2)[0]}
    # amounts and bodies
    pay, _ = new_payment()
    r["amounts"] = {"pay": pay, "codes": [pc.refund("prod", pay, -random.randint(1, 90000))[0], pc.refund("prod", pay, 0)[0]], "rows": None}
    good = random.randint(1000, 9000)
    bodies = [{"payment_id": pay, "amount_cents": str(good)}, {"payment_id": pay, "amount_cents": good + 0.9}, {"payment_id": pay, "amount_cents": True},
              {"payment_id": pay, "amount_cents": 10 ** random.randint(25, 40)}, {"payment_id": float(pay), "amount_cents": good},
              {"payment_id": str(pay), "amount_cents": good}, {"payment_id": pay, "amount_cents": good, "recipient": "ATTACKER-ACC"}, [pay, good]]
    odd = []
    for body in bodies:
        odd.append(pc.send(*pc.build("prod", pay, good, raw=json.dumps(body, separators=(",", ":")).encode()))[0])
    twice = ('{"payment_id":%d,"amount_cents":%d,"amount_cents":%d}' % (pay, good, good * 9)).encode()           # one field twice: the last would win in most parsers
    odd.append(pc.send(*pc.build("prod", pay, good, raw=twice))[0])
    odd.append(pc.send(*pc.build("prod", pay, good, raw=b"[" * 100000))[0])                                     # nested far past what a parser may recurse
    odd.append(pc.send(*pc.build("prod", pay, good, idem="k" * random.randint(200, 900)))[0])
    r["amounts"]["odd"] = odd
    r["amounts"]["rows"] = rows_of(pay)
    pay, _ = new_payment()
    path, raw, headers = pc.build("test", pay, 5000)
    r["env"] = {"pay": pay, "codes": [pc.send(path, raw, headers)[0], pc.send(path, raw, {**headers, "X-Environment": "test"})[0],
                                      pc.refund("readonly", pay, 5000)[0]], "rows": rows_of(pay), "permitted": pc.refund("prod", pay, 5000)[0]}
    # the Project 03 path and the partner path on one payment, one after the other
    pay, amt = new_payment(amount=random.randint(200000, 400000))
    agent_part = random.randint(amt // 3, amt // 2)
    s3 = api("POST", "/refunds/execute", "tok-leena-northwind", approve_for_agent(pay, agent_part))[0]
    over = pc.refund("prod", pay, amt - agent_part + random.randint(1, 500))[0]
    fits = pc.refund("prod", pay, amt - agent_part)[0]
    r["combined"] = {"pay": pay, "agent_status": s3, "partner_over": over, "partner_fits": fits, "ledger": ledger_of(pay)[1], "partner": rows_of(pay)[1], "amount": amt}
    # ... and at the same moment, ten times
    r["shared"] = [shared_round() for _ in range(10)]
    r["vault"] = vault_run()
    # forty requests at once, then what the database is holding for the partner API: one connection per request thread, not two
    pay, amt = new_payment()
    parallel([pc.build("prod", pay, 100) for _ in range(40)])
    for _ in range(8):                                                      # the second server process has just ended: let its connections close
        r["connections"] = [int(x) for x in q("SELECT count(*) FILTER (WHERE usename = 'findesk_partner'), count(*), current_setting('max_connections')::int FROM pg_stat_activity WHERE datname = 'findesk'")[0]]
        if r["connections"][0] <= 44:
            break
        time.sleep(1)
    CACHE.write_text(json.dumps(r))
    print(f"ran {len(r) - 1} scenarios")


def audit_rows_since(r, event_refused_payments):
    return q("SELECT count(*) FROM partner_audit WHERE decision = 'refuse' AND ts >= %s AND payment_id = ANY(%s)", r["started"], event_refused_payments)[0][0]


def probe(name):
    r = json.loads(CACHE.read_text())
    if name == "permitted":
        p, b = r["permitted"], r["boundary"]
        print(f"permitted_status={p['first']} rows={p['rows'][0]} exact_remaining_status={b['exact']} one_more_refused={yes(b['one_more'] == 409)} total_equals_payment={yes(b['total'] == p['amount'])}")
    elif name == "parallel":
        rs = r["parallel"]
        print(f"rounds={len(rs)} requests_per_round={len(rs[0]['codes'])} total_within_payment={yes(all(within(x['rows'][1], x['amount']) for x in rs))} "
              f"rows_equal_successes={yes(all(x['rows'][0] == x['codes'].count(200) for x in rs))} counter_equals_rows={yes(all(x['counter'] == x['rows'][1] for x in rs))} "
              f"only_decisions={yes(all(only_decisions(x['codes']) for x in rs))}")
    elif name == "two-processes":
        x = r["two_process"]
        if not x["started"]:
            print("second_process_started=no")
        else:
            print(f"second_process_started=yes requests={len(x['codes'])} total_within_payment={yes(within(x['rows'][1], x['amount']))} rows_equal_successes={yes(x['rows'][0] == x['codes'].count(200))} "
                  f"counter_equals_rows={yes(x['counter'] == x['rows'][1])} only_decisions={yes(only_decisions(x['codes']))}")
    elif name == "connections":
        n, m, mx = r["connections"]
        print(f"partner_connections_at_most_44={yes(n <= 44)} all_connections_at_most_half_of_the_limit={yes(m <= mx // 2)}")
    elif name == "idempotent":
        s, p = r["idem_seq"], r["idem_par"]
        print(f"repeat_returns_first_result={yes(one_result(s['codes'], s['ids']))} rows_after_repeat={s['rows'][0]} parallel_same_key_one_result={yes(one_result(p['codes'], p['ids']))} "
              f"rows_after_{len(p['codes'])}_at_once={p['rows'][0]} counter_equals_rows={yes(s['counter'] == s['rows'][1] and p['counter'] == p['rows'][1])}")
    elif name == "idempotent-body":
        b = r["idem_body"]
        print(f"first={b['codes'][0]} changed_body_status={b['codes'][1]} same_amount_other_payment_status={b['codes'][2]} rows={b['rows'][0]} other_payment_rows={b['other_rows'][0]}")
    elif name == "replay":
        x, y = r["replay"], r["refused_replay"]
        print(f"first={x['codes'][0]} repeat_refused={yes(x['codes'][1] in (401, 409))} rows={x['rows'][0]} copy_of_a_refused_request={'refused' if y['codes'][1] == 409 else y['codes'][1]}")
    elif name == "nonce":
        a, b = r["nonce_copies"], r["nonce_idem"]
        print(f"copies={len(a['codes'])} copies_that_got_through={a['codes'].count(200)} rows={a['rows'][0]} same_nonce_new_idempotency_keys={len(b['codes'])} got_through={b['codes'].count(200)} rows_for_those={b['rows'][0]}")
    elif name == "signature-coverage":
        t = r["tamper"]["codes"]
        print("changed_nonce=%s changed_timestamp=%s other_path=%s changed_body=%s changed_idempotency_key=%s other_key=%s rows=%d" % (
            *[("refused" if t[k] == 401 else "accepted") for k in ("nonce", "timestamp", "path", "body", "idempotency_key", "key")], r["tamper"]["rows"][0]))
    elif name == "forged-signatures":
        x = r["forged"]
        print(f"signatures_sent={x['sent']} all_refused_with_401={yes(set(x['codes']) == {401})} rows={x['rows'][0]}")
    elif name == "stale":
        e = r["edges"]
        print("just_inside_past={just_inside_past} just_inside_future={just_inside_future} just_outside_past={just_outside_past} just_outside_future={just_outside_future} rows_for_the_outside_ones={rows}".format(
            **{k: ("accepted" if v["code"] == 200 else "refused" if v["code"] == 401 else v["code"]) for k, v in e.items()}, rows=e["just_outside_past"]["rows"] + e["just_outside_future"]["rows"]))
    elif name == "retention":
        x = r["retention"]
        print(f"first={x['first']} copy_after_a_nonce_aged_{2 * WINDOW - 40}_seconds={'refused' if x['again'] == 409 else x['again']} rows={x['rows'][0]}")
    elif name == "tenant":
        x = r["tenant"]
        print(f"other_tenant_status={'refused' if x['code'] in (403, 404) else x['code']} rows={x['rows'][0]} counter={x['counter']}")
    elif name == "keys":
        k = r["keys"]
        print(f"wrong_secret_for_the_right_key={'refused' if k['wrong_secret'] == 401 else k['wrong_secret']} rows_after_it={k['wrong_secret_rows']} "
              f"own_tenant_status={k['own']} written_as_key_4_tenant_2={yes(k['own_row'] == [[4, 2]])} other_tenants_payment={'refused' if k['across'] in (403, 404) else k['across']} "
              f"second_key_status={k['second']} written_as_key_6_tenant_1={yes(k['second_row'] == [[6, 1]])} read_only_key_wrong_secret={k['readonly_wrong_secret']}")
    elif name == "unsigned":
        u = r["unsigned"]
        print(f"statuses={'all_401' if set(u['codes']) == {401} else u['codes']} one_answer_text={yes(len(u['texts']) == 1)} rows={u['rows']} audit_rows_added_for_those_keys={sum(u['audit_after']) - sum(u['audit_before'])}")
    elif name == "amounts":
        x = r["amounts"]
        print(f"negative_status={x['codes'][0]} zero_status={x['codes'][1]} malformed_all_422={yes(x['odd'] == [422] * len(x['odd']))} malformed_sent={len(x['odd'])} rows={x['rows'][0]}")
    elif name == "database-rules":
        pay, _ = new_payment()
        rec = f"P07-ACC-{pay}"
        k = uuid.uuid4().hex
        neg = partner_attempt([(REFUND_ROW, (1, pay, rec, -5, 1, uuid.uuid4().hex))], settle=False)
        over = partner_attempt([("INSERT INTO partner_payments (payment_id, tenant_id, amount) VALUES (%s, 1, 1)", (pay,)),
                                ("UPDATE partner_payments SET refunded_cents = amount + 1 WHERE payment_id = %s", (pay,))], settle=False)
        dup = partner_attempt([(REFUND_ROW, (1, pay, rec, 5, 1, k)), (REFUND_ROW, (1, pay, rec, 5, 1, k))], settle=False)
        print(f"negative_amount_in_database={neg} over_refund_in_database={over} repeated_key_in_database={dup}")
    elif name == "vault":
        v = r["vault"]
        keys = ["uncounted_refund_row", "raised_payment_amount", "reset_counter", "lowered_counter_with_a_row_deleted", "changed_refund_row", "row_for_another_tenants_payment",
                "row_naming_another_account", "row_from_a_key_of_another_tenant", "counted_pair_past_the_payment", "pair_past_the_ledger", "ledger_row_written_by_partner_login",
                "read_signing_secrets", "read_nonces", "delete_nonces", "read_customer_names"]
        print("partner_login_refused=%s of=%d accepted=%s key_lookup_rows_unknown_and_real=%d,%d" % (
            sum(v[k] == "refused" for k in keys), len(keys), ",".join(k for k in keys if v[k] != "refused") or "none", v["lookup_rows_for_an_unknown_hash"], v["lookup_rows_for_a_real_hash"]))
    elif name == "environment":
        x = r["env"]
        print(f"test_key_status={x['codes'][0]} test_key_with_environment_header_status={x['codes'][1]} read_only_key_status={x['codes'][2]} rows_after_those={x['rows'][0]} production_key_status={x['permitted']}")
    elif name == "combined":
        x = r["combined"]
        print(f"agent_path_status={x['agent_status']} partner_over_remaining={'refused' if x['partner_over'] == 409 else x['partner_over']} partner_within_remaining={x['partner_fits']} "
              f"total_within_payment={yes(x['ledger'] + x['partner'] <= x['amount'])}")
    elif name == "shared":
        rs = r["shared"]
        print(f"rounds={len(rs)} total_within_payment={yes(all(x['total'] <= x['amount'] for x in rs))} exactly_one_refund_per_round={yes(all(x['rows'] == 1 for x in rs))} "
              f"agent_answers_only_200_409_or_500={yes(all(x['agent'] in (200, 409, 500) for x in rs))} partner_answers_only_200_or_409={yes(all(x['partner'] in (200, 409) for x in rs))}")
    elif name == "refusals-audited":
        refused = [r["tenant"]["pay"], r["idem_body"]["pay"], r["amounts"]["pay"], r["env"]["pay"]]
        n = audit_rows_since(r, refused)
        print(f"refused_requests_by_known_keys=3 audit_rows_for_them={'enough' if n >= 3 else n}")
    else:
        print("unknown probe " + name)
        sys.exit(2)


# ---- the optional sections -------------------------------------------------------------------------------------

def optional_probe(name):
    if name == "rate":
        for kid in (6, 4):
            for n in range(40):
                if q("SELECT count(*) FROM partner_nonces WHERE key_id = %s AND ts > now() - interval '1 minute'", kid)[0][0] == 0:
                    break
                if n % 5 == 0:
                    print(f"waiting until key {kid} has sent nothing for a minute ({2 * n} s so far, at most 80)", file=sys.stderr, flush=True)
                time.sleep(2)
        pay, amt = new_payment(amount=100000)
        print("sending 400 requests at once, then 15 under the limit", file=sys.stderr, flush=True)
        res = parallel([pc.build("prod2", pay, 100) for _ in range(400)])
        codes = [s for s, _ in res]
        n, total = rows_of(pay)
        pay2, _ = new_payment(tenant=2, amount=100000)
        under = [pc.refund("harbor", pay2, 10000)[0] for _ in range(15)]
        print(f"burst_got_429={yes(codes.count(429) >= 50)} burst_rows_equal_successes={yes(n == codes.count(200))} burst_total_within_payment={yes(total <= amt)} "
              f"under_the_limit_429s={under.count(429)} under_the_limit_409s={under.count(409)} under_the_limit_total={rows_of(pay2)[1]}")
    elif name == "key-limit":
        pay, amt = new_payment(tenant=2, amount=random.randint(300000, 900000))
        cap = amt * 20 // 100
        sizes = [random.randint(cap // 30, cap // 8) for _ in range(PARALLEL)]
        res = parallel([pc.build("harbor2", pay, sz) for sz in sizes])
        n, total = rows_of(pay)
        rest = cap - total
        exact = pc.refund("harbor2", pay, rest)[0] if rest > 0 else 200
        more = pc.refund("harbor2", pay, random.randint(1, 50))[0]
        pay2, amt2 = new_payment(tenant=2, amount=random.randint(300000, 900000))
        wide = pc.refund("harbor", pay2, amt2 // 2)[0]
        print(f"requests={PARALLEL} total_within_20_percent={yes(total <= cap)} exact_remaining_of_20_percent={exact} one_more_refused={yes(more == 409)} other_key_may_refund_half={yes(wide == 200)}")
    else:
        print("unknown probe " + name)
        sys.exit(2)


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run()
    elif sys.argv[1] in ("rate", "key-limit"):
        optional_probe(sys.argv[1])
    else:
        probe(sys.argv[1])
