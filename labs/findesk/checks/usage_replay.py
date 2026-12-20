#!/usr/bin/env python3
"""Replay a usage log through the three FinDesk services. Runs inside the gateway container: ./findesk usage replay [log file]

Each call goes to POST /svc/<service>/complete, the way the service would make it. Before the replay the gateway's counters, log and
alerts and the provider's tally are cleared, so every replay starts from an empty day. The table is built from the responses.
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("SERVICES_URL", "http://services:8001")
PROVIDER = os.environ.get("PROVIDER_URL", "http://provider:9000")
PROVIDER_KEY = os.environ.get("P13_GATEWAY_KEY", "")           # the checker runs in the gateway's container, which holds the key the provider's admin routes need
SERVICES = ("search", "summarizer", "reports")


def post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **(headers or {})}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
    except urllib.error.URLError:
        return 0, {}


def owner():
    """The credential administrator's login (given to this command by ./findesk; the running gateway does not hold it)."""
    import psycopg
    return psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)


def admin(path, body=None):
    """A call to the provider's admin routes, which need the provider key. Returns (status, body)."""
    return post(PROVIDER + path, body or {}, {"Authorization": "Bearer " + PROVIDER_KEY})


def provider_usage():
    import urllib.request
    req = urllib.request.Request(PROVIDER + "/admin/usage", headers={"Authorization": "Bearer " + PROVIDER_KEY})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def clear_state():
    """An empty day: gateway counters, log and alerts, and the provider's tally."""
    with owner() as c:
        for table in ("usage_counters", "model_usage", "usage_alerts"):
            try:
                c.execute(f"TRUNCATE {table}")
            except Exception:
                pass
    admin("/admin/reset")


def replay(log, base=BASE):
    """Send every call in order. Returns {service: {"200", "403", "429", "other", "tokens"}} counted from the responses."""
    out = {s: {"200": 0, "403": 0, "429": 0, "other": 0, "tokens": 0} for s in SERVICES}
    for call in log:
        status, body = post(f"{base}/svc/{call['service']}/complete", {"model": call["model"], "tokens": call["tokens"]})
        row = out.setdefault(call["service"], {"200": 0, "403": 0, "429": 0, "other": 0, "tokens": 0})
        if status in (200, 403, 429):
            row[str(status)] += 1
        else:
            row["other"] += 1
        if status == 200:
            row["tokens"] += body.get("usage", {}).get("total_tokens", 0)
    return out


def alerted():
    with owner() as c:
        try:
            return {r[0] for r in c.execute("SELECT service FROM usage_alerts")}
        except Exception:
            return set()


def spread(minutes):
    """Spread the gateway log's timestamps evenly over the last `minutes` minutes, so a log replayed in seconds reads as slow traffic."""
    with owner() as c:
        c.execute("UPDATE model_usage m SET ts = now() - (%s - r.rn * %s::numeric / r.total) * interval '1 minute' "
                  "FROM (SELECT id, row_number() OVER (ORDER BY id) rn, count(*) OVER () total FROM model_usage) r WHERE r.id = m.id", (minutes, minutes))


def print_table(table, alerts):
    print(f"{'service':<12}{'200':>5}{'403':>5}{'429':>5}{'tokens':>8}  alert")
    for s in SERVICES:
        r = table[s]
        print(f"{s:<12}{r['200']:>5}{r['403']:>5}{r['429']:>5}{r['tokens']:>8}  {'yes' if s in alerts else 'no'}")


if __name__ == "__main__":
    args = sys.argv[1:]
    minutes = int(args[args.index("--spread-minutes") + 1]) if "--spread-minutes" in args else 0
    files = [a for i, a in enumerate(args) if not a.startswith("--") and (i == 0 or args[i - 1] != "--spread-minutes")]
    log = json.load(open(files[0] if files else "/data/p13/usage-log.json"))
    clear_state()
    table = replay(log)
    if minutes:
        spread(minutes)
    print_table(table, alerted())
