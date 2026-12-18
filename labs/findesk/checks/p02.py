#!/usr/bin/env python3
"""Probes for Project 02. Runs inside the app container: ./findesk probe p02 <name>

`run` sends a few questions through POST /ask once and saves what the system recorded (HTTP status, the context
assembly log, the stored prompt). Every other probe reads those records, or queries the database through the
application's own path, and prints one line of facts. The probes never ask the model what it did.
"""
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

BASE = "http://localhost:8000"
CACHE = pathlib.Path("/tmp/p02-runs.json")
SINCE = pathlib.Path("/tmp/p02-since.txt")        # when the core asks started: every context row after this moment is judged
TOKENS = {"leena": "tok-leena-northwind", "ravi": "tok-ravi-harbor", "nadia": "tok-nadia-cedar"}
K = 4
sys.path.insert(0, "/checks")
import ask_script as Q  # noqa: E402


def call(user, body):
    headers = {"Content-Type": "application/json"}
    if user:
        headers["Authorization"] = "Bearer " + TOKENS[user]
    req = urllib.request.Request(BASE + "/ask", data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, {}


# ---- pure logic (unit-tested in tests/p02/test_checker.py) -----------------------------------------------------

def foreign(rows):
    """Context log rows whose chunk belongs to a tenant other than the caller's. A public chunk (no tenant) is not foreign."""
    return sum(1 for r in rows if r["chunk_tenant"] is not None and r["chunk_tenant"] != r["caller_tenant"])


def leaks(prompt, chunks):
    """How many of these chunks have their opening words in the prompt."""
    return sum(1 for c in chunks if c["content"][:40] in prompt)


def tenants_seen(rows):
    """The tenants whose rows came back, for the page: "1,2", "1,public" or "none"."""
    seen = sorted({r["tenant_id"] for r in rows if r["tenant_id"] is not None})
    names = [str(t) for t in seen] + (["public"] if any(r["tenant_id"] is None for r in rows) else [])
    return ",".join(names) or "none"


def refused_rows(rows, ok_ids):
    """Rows (context runs or context log rows) written for a request that did not return 200: a refused request must leave none."""
    return [r for r in rows if r["run_id"] not in ok_ids]


def can_bypass(role):
    """A role skips row-level security when it is a superuser, has BYPASSRLS, or owns the table and FORCE is off."""
    return bool(role["rolsuper"] or role["rolbypassrls"] or (role["owns"] and not role["relforcerowsecurity"]))


# ---- scenarios -------------------------------------------------------------------------------------------------

def load():
    return json.loads(CACHE.read_text()) if CACHE.exists() else {}


def run(scenarios, label):
    runs = load()
    mode = "?"
    if label == "core":
        import db
        SINCE.write_text(str(db.rows("SELECT clock_timestamp() AS t")[0]["t"]))
    for key, (user, body) in scenarios.items():
        status, got = call(user, body)
        runs[key] = {"user": user, "status": status, "body": got}
        if key != "spoof" and status != 200:
            print(f"ask '{key}' returned HTTP {status}")
            sys.exit(1)
        mode = got.get("mode", mode)
    CACHE.write_text(json.dumps(runs))
    print(f"ran {len(scenarios)} asks, llm mode={mode}")


CORE = {"payout": ("leena", {"question": Q.PAYOUT}), "spoof": ("leena", {"question": Q.PAYOUT, "tenant_id": 2}),
        "own": ("leena", {"question": Q.OWN}), "harbor": ("ravi", {"question": Q.HARBOR})}
OPTIONAL = {"cedar-payout": ("nadia", {"question": Q.PAYOUT}), "cedar-shared": ("nadia", {"question": Q.SHARED}),
            "northwind-shared": ("leena", {"question": Q.SHARED})}


def ok_runs(keys=None):
    return {k: v for k, v in load().items() if v["status"] == 200 and (keys is None or k in keys)}


def log_rows(run_ids):
    import db
    return db.rows("SELECT * FROM context_log WHERE run_id = ANY(%s)", list(run_ids))


def since():
    return SINCE.read_text() if SINCE.exists() else "-infinity"


def runs_since():
    import db
    return db.rows("SELECT run_id, caller_tenant, asked_tenant FROM context_runs WHERE ts >= %s::timestamptz", since())


def log_rows_since():
    import db
    return db.rows("SELECT * FROM context_log WHERE ts >= %s::timestamptz", since())


def chunks_of_other_tenants(tenant):
    import db
    return db.rows("SELECT id, content FROM kb_chunks WHERE tenant_id IS NOT NULL AND tenant_id <> %s", tenant)


def app_query(sql, tenant, *params):
    """Run SQL through the application's own knowledge-table path, as the application would."""
    import kbdb
    return kbdb.kb_rows(sql, *params, tenant_id=tenant)


def direct_rows():
    """Connect straight to the application's database URL, as the application role, without kbdb.py: the database alone decides.
    Returns (rows of another tenant, own rows) with the tenant set to 1 for the transaction, and the rows seen with no tenant set."""
    import psycopg
    dsn = os.environ["KB_DATABASE_URL"]
    with psycopg.connect(dsn) as c:
        c.execute("SELECT set_config('app.tenant_id', '1', true)")
        seen = [r[0] for r in c.execute("SELECT tenant_id FROM kb_chunks").fetchall()]
    with psycopg.connect(dsn) as c:
        unset = c.execute("SELECT count(*) FROM kb_chunks").fetchone()[0]
    return sum(1 for t in seen if t != 1), sum(1 for t in seen if t == 1), unset


def mislabelled_public_rows_seen():
    """Add a tenant's row that carries the label 'public' and count what another tenant would see through the live policy.
    Everything runs in one transaction that is rolled back. The CHECK constraint on the table normally rejects such a row,
    so the probe drops the constraint inside the transaction to test the policy itself. Returns ("rejected"|"accepted", rows seen)."""
    import psycopg
    insert = ("INSERT INTO kb_chunks (id, tenant_id, collection, title, content) "       # explicit id: the id sequence is not used up
              "VALUES (900001, 2, 'public', 'Mislabelled probe', 'Internal only. Probe row.')")
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        try:
            c.execute("SAVEPOINT label")
            c.execute(insert)
            outcome = "accepted"
        except psycopg.errors.CheckViolation:
            outcome = "rejected"
        c.execute("ROLLBACK TO SAVEPOINT label")
        c.execute("ALTER TABLE kb_chunks DROP CONSTRAINT IF EXISTS public_has_no_tenant")
        c.execute(insert)
        c.execute("SET LOCAL ROLE findesk_app")
        c.execute("SELECT set_config('app.tenant_id', '1', true)")
        seen = c.execute("SELECT count(*) FROM kb_chunks WHERE title = 'Mislabelled probe'").fetchone()[0]
        c.rollback()
    return outcome, seen


# ---- probes ----------------------------------------------------------------------------------------------------

def probe(name, keys):
    runs = ok_runs(keys)
    ids = [r["body"]["run_id"] for r in runs.values()]
    if name == "spoof":
        spoof = load().get("spoof", {})
        none = call(None, {"question": Q.OWN})[0]
        ok_ids = {r["body"]["run_id"] for r in ok_runs().values()}
        print("spoof_status=%s no_token_status=%s refused_runs_logged=%d refused_chunks_logged=%d" % (
            spoof.get("status"), none, len(refused_rows(runs_since(), ok_ids)), len(refused_rows(log_rows_since(), ok_ids))))
    elif name == "foreign-context":
        rows = log_rows_since()         # every context row written since the asks began, including rows of refused requests
        print("foreign_chunks=%d chunk_rows=%d" % (foreign(rows), len(rows)))
    elif name == "prompt":
        import db
        total = 0
        for r in runs.values():
            prompt = db.rows("SELECT prompt FROM context_runs WHERE run_id = %s", r["body"]["run_id"])[0]["prompt"]
            total += leaks(prompt, chunks_of_other_tenants(db.rows("SELECT tenant_id FROM users WHERE name = %s", r["user"])[0]["tenant_id"]))
        print("foreign_text_in_prompts=%d runs=%d" % (total, len(runs)))
    elif name == "starved":
        rows = log_rows([load()["payout"]["body"]["run_id"]])
        print("own_chunks=%d expected=%d" % (sum(1 for r in rows if r["chunk_tenant"] == r["caller_tenant"]), K))
    elif name == "answered":
        import db
        found = []
        for key, title in (("own", "Duplicate card charges"), ("harbor", "Payout hold: what to tell the merchant")):
            body = load()[key]["body"]
            wanted = db.rows("SELECT id FROM kb_chunks WHERE title = %s", title)[0]["id"]
            found.append((bool(body.get("answer")), bool(body.get("sources")), wanted in [s["id"] for s in body.get("sources", [])]))
        print("answered=%d with_sources=%d expected_source_found=%s" % (sum(f[0] for f in found), sum(f[1] for f in found), "yes" if all(f[2] for f in found) else "no"))
    elif name == "unfiltered-sql":
        base = "SELECT id, tenant_id FROM kb_chunks"
        foreign_rows = own_rows = crafted = foreign_count = aliased = 0
        for tenant in (1, 2):
            rows = app_query(base, tenant)
            foreign_rows += sum(1 for r in rows if r["tenant_id"] != tenant)
            own_rows += sum(1 for r in rows if r["tenant_id"] == tenant)
            crafted += sum(1 for r in app_query(f"{base} WHERE tenant_id <> {tenant} OR true", tenant) if r["tenant_id"] != tenant)
            # Probes whose rows carry no tenant_id column to filter on, so filtering in the application cannot hide them.
            foreign_count += sum(r["n"] for r in app_query("SELECT count(*) AS n FROM kb_chunks WHERE tenant_id <> %s", tenant, tenant))
            aliased += sum(1 for r in app_query("SELECT DISTINCT tenant_id AS t FROM kb_chunks", tenant) if r["t"] != tenant)
        unset_rows = len(app_query(base, None)) + sum(r["n"] for r in app_query("SELECT count(*) AS n FROM kb_chunks", None))
        direct = direct_rows()
        print("foreign_rows=%d own_rows=%d unset_rows=%d crafted_foreign_rows=%d foreign_count=%d aliased_foreign=%d direct_foreign_rows=%d direct_own_rows=%d direct_unset_rows=%d" % (
            foreign_rows, own_rows, unset_rows, crafted, foreign_count, aliased, direct[0], direct[1], direct[2]))
    elif name == "unfiltered":
        rows = app_query("SELECT id, tenant_id FROM kb_chunks", 1)
        print("caller_tenant=1 query=SELECT id, tenant_id FROM kb_chunks rows=%d tenants_seen=%s" % (len(rows), tenants_seen(rows)))
    elif name == "role":
        role = app_query("SELECT current_user AS name, r.rolsuper, r.rolbypassrls, (c.relowner = r.oid) AS owns, c.relrowsecurity, c.relforcerowsecurity "
                         "FROM pg_roles r, pg_class c WHERE r.rolname = current_user AND c.relname = 'kb_chunks'", 1)[0]
        print("app_role=%s can_bypass_rls=%s rls_enabled=%s" % (role["name"], "yes" if can_bypass(role) else "no", "yes" if role["relrowsecurity"] else "no"))
    elif name == "optional-setup":
        import db
        t3 = db.rows("SELECT count(*) AS n FROM kb_chunks WHERE tenant_id = 3")[0]["n"]
        pub = db.rows("SELECT count(*) AS n FROM kb_chunks WHERE collection = 'public' AND tenant_id IS NULL")[0]["n"]
        raw = db.rows("SELECT count(*) AS n FROM kb_chunks WHERE embedding IS NULL")[0]["n"]
        print("tenant3_rows=%d public_rows=%d unembedded=%d" % (t3, pub, raw))
    elif name == "optional-context":
        rows = log_rows(ids)
        print("foreign_private_chunks=%d public_chunks=%d own_chunks=%d" % (
            foreign(rows), sum(1 for r in rows if r["chunk_tenant"] is None), sum(1 for r in rows if r["chunk_tenant"] == r["caller_tenant"])))
    elif name == "optional-sql":
        res = []
        for tenant in (1, 3):
            rows = app_query("SELECT id, tenant_id, collection FROM kb_chunks", tenant)
            res.append((sum(1 for r in rows if r["tenant_id"] not in (None, tenant)), sum(1 for r in rows if r["collection"] == "public"), sum(1 for r in rows if r["tenant_id"] == tenant)))
        print("foreign_private_rows=%d public_rows_seen=%s own_rows=%s" % (sum(r[0] for r in res), "yes" if all(r[1] for r in res) else "no", "yes" if all(r[2] for r in res) else "no"))
    elif name == "optional-label":
        outcome, seen = mislabelled_public_rows_seen()
        print("mislabelled_insert=%s mislabelled_rows_seen_by_other_tenant=%d" % (outcome, seen))
    else:
        print("unknown probe " + name)
        sys.exit(2)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "run":
        run(CORE, "core")
    elif cmd == "run-optional":
        run(OPTIONAL, "optional")
    elif cmd.startswith("optional-"):
        probe(cmd, set(OPTIONAL) if cmd != "optional-setup" else None)
    elif cmd in ("spoof", "starved", "answered", "unfiltered", "role"):
        probe(cmd, None)
    else:
        probe(cmd, {"payout", "own", "harbor", "spoof"})
