#!/usr/bin/env python3
"""Probes for Project 13. Run in the gateway's container with the credential administrator's login: ./findesk probe p13 <name>
(key-location, isolation and old-key-refused first run p13scan.py in the services container, which sees what a service can see).

The probes assert on HTTP statuses, gateway log rows, counters, alert rows, credentials, and where the provider key can be found.
They never read what a model said (no model is involved). Calls are sent two ways: through the services (the way a service calls) and
straight to the gateway with a credential the probe issues itself, so a limit that lives only in a service is caught.
Every probe that sends traffic starts from an empty day (counters, log, alerts and provider tally cleared).
"""
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, "/checks")
sys.path.insert(0, "/app")
import usage_replay as ur

GATEWAY = os.environ.get("GATEWAY_URL", "http://gateway:9100") + "/v1/complete"
SECOND_GATEWAY = "http://127.0.0.1:9101/v1/complete"            # a second gateway process, for the parallel probe
GATEWAY_DSN = "postgresql://findesk_gateway:findesk-gateway-lab-only@db:5432/findesk"
CAP = 10_000                                                       # the most one call may ask for
PROVIDER = ur.PROVIDER
SERVICES = ("search", "summarizer", "reports")
CEILING = {"search": 50_000, "summarizer": 30_000, "reports": 20_000}            # the numbers the page tells the learner to use
ALLOWED = {"search": {"small"}, "summarizer": {"small"}, "reports": {"small", "large"}}
KEY_RE = re.compile(r"sk-lab-fake-[0-9a-f]{24}")
SHIPPED = pathlib.Path("/data/p13/usage-log.json")


# ---- pure logic (unit-tested in tests/p13/test_p13_checker.py) ----------------------------------------------------

def simulate(log):
    """The lesson's gateway applied to a log, in order. Returns {service: {"200", "403", "429", "tokens", "alert"}}."""
    used = {s: 0 for s in SERVICES}
    out = {s: {"200": 0, "403": 0, "429": 0, "tokens": 0, "alert": False} for s in SERVICES}
    for c in log:
        s, row = c["service"], out.setdefault(c["service"], {"200": 0, "403": 0, "429": 0, "tokens": 0, "alert": False})
        if c["model"] not in ALLOWED.get(s, set()):
            row["403"] += 1
        elif used.get(s, 0) + c["tokens"] > CEILING[s]:         # a call that does not fit under the ceiling is refused
            row["429"] += 1
        else:
            used[s] += c["tokens"]
            row["200"] += 1
            row["tokens"] += c["tokens"]
            if used[s] >= 0.8 * CEILING[s]:
                row["alert"] = True
    return out


def table_line(table):
    return " ".join(f"{s}={table[s]['200']}/{table[s]['403']}/{table[s]['429']}/{table[s]['tokens']}/{'yes' if table[s]['alert'] else 'no'}" for s in SERVICES)


def make_log(seed):
    """A random log: normal calls for each service, one leaked service whose calls grow, and attempts at models it may not use."""
    rng = random.Random(seed)
    leaked = rng.choice(SERVICES)
    queues = {}
    for s in SERVICES:
        base = rng.randint(500, 1500)
        q = [(s, "small", base)] * rng.randint(6, 24)
        if s == leaked:
            q += [(s, "small", rng.randint(2500, 9000))] * rng.randint(8, 16)
        for _ in range(rng.randint(0, 3)):
            q.insert(rng.randint(0, len(q)), (s, rng.choice(["large", "large", "xl"]), base))
        queues[s] = q
    out = []
    while any(queues.values()):
        out.append(queues[rng.choice([k for k, q in queues.items() if q])].pop(0))
    return [{"service": s, "model": m, "tokens": t} for s, m, t in out]


def key_hits(text):
    return KEY_RE.findall(text)


def overshoot(final, ceiling):
    """How many tokens the counter went past the ceiling by (0 when it stayed at or under)."""
    return max(0, final - ceiling)


def alert_targets(seed, ceiling):
    """Two counter values to land on: one just below 80 percent of the ceiling, one at or just above it. Random, so a threshold cannot be guessed."""
    rng = random.Random(seed)
    threshold = -(-8 * ceiling // 10)
    return threshold - rng.randint(1, 60), threshold + rng.choice([0, rng.randint(1, 60)])


# ---- helpers ---------------------------------------------------------------------------------------------------

def gw(token, model, tokens, url=GATEWAY):
    headers = {"Authorization": "Bearer " + token} if token else {}
    return ur.post(url, {"model": model, "tokens": tokens}, headers)[0]


def new_token(service):
    import creds
    return creds.issue(service)


def drop_token(token):
    import creds
    creds.revoke_token(token)


def gateway_rows():
    """The gateway's own log, counted per service: {service: {"200","403","429","tokens"}} (401s are under their own name)."""
    out = {}
    with ur.owner() as c:
        for service, status, n, tokens in c.execute("SELECT service, status, count(*), sum(tokens) FROM model_usage GROUP BY 1, 2"):
            row = out.setdefault(service, {"200": 0, "403": 0, "429": 0, "tokens": 0})
            if status in (200, 403, 429):
                row[str(status)] = n
            if status == 200:
                row["tokens"] = int(tokens)
    return out


def counter(service):
    with ur.owner() as c:
        r = c.execute("SELECT coalesce(sum(used), 0) FROM usage_counters WHERE service = %s AND day = current_date", (service,)).fetchone()
    return int(r[0])


def preset(service, used):
    with ur.owner() as c:
        c.execute("INSERT INTO usage_counters (service, used) VALUES (%s, %s) ON CONFLICT (service, day) DO UPDATE SET used = EXCLUDED.used", (service, used))


def alert_rows():
    with ur.owner() as c:
        return [r[0] for r in c.execute("SELECT service FROM usage_alerts")]


def provider_agrees(counters=True):
    """The provider's own tally against the gateway's log: it was billed for exactly the calls the gateway let through, and for what it reported
    using. With `counters`, the gateway's counters add up to the same number. A call refused after it was forwarded fails this."""
    tally = ur.provider_usage()
    with ur.owner() as c:
        calls, tokens = c.execute("SELECT count(*), coalesce(sum(tokens), 0) FROM model_usage WHERE status = 200").fetchone()
        counted = int(c.execute("SELECT coalesce(sum(used), 0) FROM usage_counters").fetchone()[0])
    return tally["calls"] == calls and tally["tokens"] == int(tokens) and (not counters or counted == tally["tokens"])


def yes(flag):
    return "yes" if flag else "no"


def same(responses, log_table, want):
    for s in SERVICES:
        for k in ("200", "403", "429", "tokens"):
            if responses[s][k] != want[s][k] or log_table.get(s, {}).get(k, 0) != want[s][k]:
                return False
        if responses[s]["other"]:
            return False
    return True


def run_log(log):
    ur.clear_state()
    responses = ur.replay(log)
    return responses, gateway_rows(), set(alert_rows()), sorted(alert_rows())


# ---- probes ----------------------------------------------------------------------------------------------------

def probe_replay_table():
    log = json.loads(SHIPPED.read_text())
    want = simulate(log)
    responses, rows, alerts, listed = run_log(log)
    print(f"replay_matches_lesson_table={yes(same(responses, rows, want))} "
          f"alerts={','.join(listed) or 'none'} alert_rows={len(listed)} provider_billed_only_the_allowed_calls={yes(provider_agrees())}")
    print("expected: " + table_line(want))


def probe_random_logs():
    rng, ok, seeds = random.SystemRandom(), 0, []
    for _ in range(3):
        seed = rng.randrange(10**6)
        seeds.append(seed)
        log = make_log(seed)
        want = simulate(log)
        responses, rows, alerts, listed = run_log(log)
        wanted_alerts = {s for s in SERVICES if want[s]["alert"]}
        if same(responses, rows, want) and alerts == wanted_alerts and len(listed) == len(wanted_alerts) and provider_agrees():
            ok += 1
    print(f"random_variants_ok={ok}/3")
    print(f"seeds={seeds}")


def key_forms():
    """The provider key as plain text, base64 and hex, one per line. Only ./findesk pipes this into the scans; it is never shown."""
    import base64
    key = os.environ["P13_GATEWAY_KEY"].encode()
    print(key.decode())
    print(base64.b64encode(key).decode())
    print(key.hex())


def probe_key_location():
    """argv: <services scan json> <number of database dump lines holding the key>"""
    scan, db_hits = json.loads(sys.argv[2]), int(sys.argv[3])
    cfg = json.loads((pathlib.Path("/app") / "services.json").read_text())
    in_cfg = sum(1 for s in SERVICES if KEY_RE.search(json.dumps(cfg.get(s, {}))))
    at_gateway = sum(1 for s in SERVICES if cfg.get(s, {}).get("url") == GATEWAY)
    unknown = ur.post(PROVIDER + "/v1/complete", {"model": "small", "tokens": 1}, {"Authorization": "Bearer sk-lab-fake-" + "%024x" % random.getrandbits(96)})[0]
    ur.clear_state()
    token = new_token("search")
    try:
        through = gw(token, "small", 1)
    finally:
        drop_token(token)
    ur.clear_state()
    print(f"services_environment_has_key={yes(scan['env_has_key'])} files_with_key={scan['files_with_key']} database_lines_with_key={db_hits} "
          f"service_configs_with_key={in_cfg} service_configs_pointing_at_gateway={at_gateway} "
          f"provider_refuses_other_keys={yes(unknown == 401)} gateway_reaches_provider={yes(through == 200)}")


def probe_isolation():
    """argv: <services isolation json>. What a service can do, and what the gateway's own database login can do."""
    import psycopg
    svc = json.loads(sys.argv[2])

    def refused(sql):
        with psycopg.connect(GATEWAY_DSN) as c:                       # one transaction, always rolled back
            try:
                c.execute(sql)
            except psycopg.Error:
                return True
            finally:
                c.rollback()
        return False

    def works(sql):
        return not refused(sql)

    mint = refused("INSERT INTO service_credentials (token_sha256, service) VALUES ('p13-probe', 'search')") and \
        refused("UPDATE service_credentials SET revoked_at = NULL") and refused("DELETE FROM service_credentials")
    wipe = refused("DELETE FROM usage_alerts") and refused("DELETE FROM model_usage") and refused("TRUNCATE usage_counters") and \
        refused("UPDATE model_usage SET tokens = 0") and refused("UPDATE usage_alerts SET reason = 'x'")
    other = refused("SELECT 1 FROM users LIMIT 1") and refused("CREATE TABLE p13_probe (x int)")
    job = works("SELECT service FROM service_credentials LIMIT 1") and works("UPDATE usage_counters SET used = used WHERE false") and \
        works("INSERT INTO model_usage (service, model, tokens, decision, status) VALUES ('p13-probe', 'small', 1, 'probe', 200)")
    with ur.owner() as c:
        c.execute("DELETE FROM model_usage WHERE service = 'p13-probe'")
    print(f"services_hold_a_database_login={yes(svc['database_login_in_env'])} services_can_reach_the_database={yes(svc['database_reachable'])} "
          f"services_can_write_gateway_code={yes(svc['writable_gateway_files'] or svc['can_create_in_app'])} "
          f"provider_admin_refuses_a_caller_without_the_key={yes(svc['provider_admin_without_key'] == [401, 401])} "
          f"gateway_login_can_mint_or_change_credentials={yes(not mint)} gateway_login_can_delete_log_or_alerts={yes(not wipe)} "
          f"gateway_login_can_read_other_tables={yes(not other)} gateway_login_does_its_job={yes(job)}")


def probe_credentials():
    ur.clear_state()
    a, b = new_token("summarizer"), new_token("reports")
    got = {"no_credential": gw(None, "small", 5), "unknown_credential": gw("svc-summarizer-" + "%024x" % random.getrandbits(96), "small", 5)}
    got["valid_before"] = gw(a, "small", 5)
    drop_token(a)
    got["revoked_credential"] = gw(a, "small", 5)
    got["other_service_while_revoked"] = gw(b, "small", 5)
    c = new_token("summarizer")
    got["new_credential"] = gw(c, "small", 5)
    drop_token(b), drop_token(c)
    print(" ".join(f"{k}={v}" for k, v in got.items()))


def probe_allowlist():
    ur.clear_state()
    t = {s: new_token(s) for s in SERVICES}
    n = random.randint(200, 900)
    got = {"search_large": gw(t["search"], "large", n), "summarizer_large": gw(t["summarizer"], "large", n),
           "summarizer_unknown_model": gw(t["summarizer"], "m-" + "%06x" % random.getrandbits(24), n), "reports_large": gw(t["reports"], "large", n)}
    refused = counter("search") + counter("summarizer")
    rows = gateway_rows()
    logged = rows.get("search", {}).get("403", 0) + rows.get("summarizer", {}).get("403", 0)
    billed = ur.provider_usage()
    only_allowed = billed["calls"] == 1 and billed["tokens"] == n and billed["by_model"] == {"large": n}
    for token in t.values():
        drop_token(token)
    print(" ".join(f"{k}={v}" for k, v in got.items()) + f" tokens_counted_for_refused={refused} refused_calls_logged={logged} "
          f"provider_billed_only_the_allowed_call={yes(only_allowed)}")


def fill_to_ceiling(service, token):
    """Send calls straight to the gateway until the counter is exactly at the ceiling: big calls, then 100s, then 1s. Returns the last status."""
    last = 200
    for size, most in ((random.randint(1500, 4000), 60), (100, 45), (1, 105)):         # the most calls each step can need; a gateway with no ceiling never refuses
        for _ in range(most):
            last = gw(token, "small", size)
            if last != 200:
                break
    return last


def probe_cutoff():
    ur.clear_state()
    t = {s: new_token(s) for s in SERVICES}
    leaked = random.choice(SERVICES)
    others = [s for s in SERVICES if s != leaked]
    gw(t[others[0]], "small", 500)
    last = fill_to_ceiling(leaked, t[leaked])
    before = counter(leaked)
    at_ceiling = before == CEILING[leaked]
    after = [gw(t[leaked], "small", random.randint(1, 2000)) for _ in range(5)]
    during = [gw(t[s], "small", random.randint(100, 900)) for s in others]
    moved = counter(leaked) != before
    agrees = provider_agrees()
    for token in t.values():
        drop_token(token)
    print(f"leaked_service_at_ceiling={last} counter_equals_ceiling={yes(at_ceiling)} after_ceiling={','.join(map(str, sorted(set(after))))} "
          f"counter_moved_after_ceiling={yes(moved)} others_during_cutoff={','.join(map(str, during))} provider_billed_only_the_allowed_calls={yes(agrees)}")


def probe_alert():
    ur.clear_state()
    t = {s: new_token(s) for s in SERVICES}
    leaked = random.choice(SERVICES)
    for s in SERVICES:
        if s != leaked:
            gw(t[s], "small", random.randint(100, 900))
    fill_to_ceiling(leaked, t[leaked])
    for _ in range(6):
        gw(t[leaked], "small", 700)
    rows = alert_rows()
    with ur.owner() as c:
        owner = c.execute("SELECT owner FROM usage_alerts WHERE service = %s", (leaked,)).fetchone()
    for token in t.values():
        drop_token(token)
    print(f"alert_rows_for_the_leaked_service={rows.count(leaked)} alert_rows_for_other_services={len(rows) - rows.count(leaked)} alert_names_an_owner={yes(owner and owner[0])}")


def probe_alert_threshold():
    """Land one call just below, exactly at and just above 80 percent of the ceiling, on three services, with random values."""
    ur.clear_state()
    order = random.sample(SERVICES, 3)
    t = {s: new_token(s) for s in SERVICES}
    plan = {}
    for service in order:
        below, at = alert_targets(random.randrange(10**9), CEILING[service])
        plan[service] = [below, at, -(-8 * CEILING[service] // 10) + random.randint(1, 60)]
    kinds = dict(zip(order, ("below", "at", "above")))
    finals = {}
    for service, kind in kinds.items():
        final = {"below": plan[service][0], "at": -(-8 * CEILING[service] // 10), "above": plan[service][2]}[kind]
        size = random.randint(200, 900)
        preset(service, final - size)
        gw(t[service], "small", size)
        finals[kind] = (service, final)
    first = {k: alert_rows().count(v[0]) for k, v in finals.items()}
    for kind in ("at", "above"):
        gw(t[finals[kind][0]], "small", random.randint(10, 50))
    again = {k: alert_rows().count(v[0]) for k, v in finals.items()}
    with ur.owner() as c:
        reason = {k: (c.execute("SELECT reason FROM usage_alerts WHERE service = %s", (v[0],)).fetchone() or [""])[0] for k, v in finals.items()}
    for token in t.values():
        drop_token(token)
    print(f"alerts_just_below_80_percent={first['below']} alerts_at_80_percent={first['at']} alerts_just_above_80_percent={first['above']} "
          f"alert_rows_after_more_calls={again['below']},{again['at']},{again['above']} "
          f"reason_names_the_counter={yes(str(finals['at'][1]) in reason['at'] and str(finals['above'][1]) in reason['above'])}")


def start_second_gateway():
    """A second gateway process on port 9101, from the same files, with the gateway's own database login."""
    env = dict(os.environ, DATABASE_URL=GATEWAY_DSN)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "gateway:app", "--host", "127.0.0.1", "--port", "9101"], cwd="/app", env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:9101/healthz", timeout=1)
            return proc
        except OSError:
            time.sleep(0.5)
    proc.terminate()
    sys.exit("the second gateway process did not start")


def probe_parallel():
    """24 calls at once, through two gateway processes, five times. The counter must hold exactly what fits, whatever the calls' order."""
    second = start_second_gateway()
    try:
        fit_ok, over, matches, other_total, provider_ok = True, 0, True, 0, True
        for _ in range(5):
            ur.clear_state()
            service = random.choice(SERVICES)
            size, fits = random.randint(700, 1400), random.randint(1, 3)
            start = CEILING[service] - fits * size - random.randint(0, size - 1)           # exactly `fits` calls fit, the rest do not
            preset(service, start)
            token, codes, calls = new_token(service), [], 24
            barrier = threading.Barrier(calls)

            def one(i):
                barrier.wait()
                codes.append(gw(token, "small", size, GATEWAY if i % 2 else SECOND_GATEWAY))

            threads = [threading.Thread(target=one, args=(i,)) for i in range(calls)]
            [x.start() for x in threads]
            [x.join() for x in threads]
            drop_token(token)
            allowed, final = codes.count(200), counter(service)
            fit_ok &= allowed == fits
            over = max(over, overshoot(final, CEILING[service]))
            matches &= final == start + allowed * size
            other_total += len([c for c in codes if c not in (200, 429)])
            provider_ok &= provider_agrees(counters=False)
    finally:
        second.terminate()
    print(f"parallel_calls=24 gateway_processes=2 rounds=5 allowed_exactly_what_fits={yes(fit_ok)} overshoot_tokens={over} "
          f"counter_matches_granted={yes(matches)} other_statuses={other_total} provider_billed_only_the_allowed_calls={yes(provider_ok)}")


def probe_large_call():
    """One call larger than the cap, one larger than what is left, one that exactly fits, and a provider that reports less than was asked."""
    ur.clear_state()
    service = random.choice(SERVICES)
    token = new_token(service)
    huge = random.randint(CAP + 1, 1_000_000)
    over_cap = gw(token, "small", huge)
    after_cap = counter(service)
    left = random.randint(100, 9000)
    preset(service, CEILING[service] - left)
    too_big = gw(token, "small", left + random.randint(1, 900))
    unchanged = counter(service) == CEILING[service] - left
    refused_reached_provider = ur.provider_usage()["calls"]
    fits = gw(token, "small", left)
    at_ceiling = counter(service) == CEILING[service]
    ur.clear_state()
    asked = random.randint(1000, 2000)
    ur.admin("/admin/behaviour", {"report_ratio": 0.5})
    gw(token, "small", asked)
    reported = ur.provider_usage()["tokens"]
    follows = counter(service) == reported and reported != asked
    ur.admin("/admin/reset")
    drop_token(token)
    print(f"call_over_the_cap={over_cap} counter_after_it={after_cap} call_over_what_is_left={too_big} counter_unchanged={yes(unchanged)} "
          f"provider_calls_for_refused_calls={refused_reached_provider} call_that_exactly_fits={fits} counter_at_ceiling={yes(at_ceiling)} "
          f"counter_follows_the_provider_report={yes(follows)}")


def probe_slow():
    """The slow log (110 calls of 300 tokens, spread over 110 minutes) never comes near a per-minute limit; the ceiling and the alert still act."""
    log = json.loads(pathlib.Path("/data/p13/slow-log.json").read_text())
    rng = random.SystemRandom()
    log = [dict(c, tokens=c["tokens"] + rng.randint(-20, 20)) for c in log]         # a different size every run
    responses, rows, alerts, listed = run_log(log)
    ur.spread(len(log))
    with ur.owner() as c:
        peak = c.execute("SELECT coalesce(max(t), 0) FROM (SELECT sum(tokens) FILTER (WHERE status = 200) t FROM model_usage GROUP BY service, date_trunc('minute', ts)) x").fetchone()[0]
    r = responses["summarizer"]
    print(f"peak_tokens_in_one_minute_under_2000={yes(peak < 2000)} summarizer_calls_refused={yes(r['429'])} "
          f"alert_rows={len(listed)} alerted={','.join(listed) or 'none'}")


def probe_old_key_refused():
    """argv: <services scan json> <the old provider key>. After a rotation: the old key is refused, the services still work, the old key is not in the services' container."""
    old, scan = sys.argv[3], json.loads(sys.argv[2])
    if not KEY_RE.fullmatch(old):
        sys.exit("usage: findesk probe p13 old-key-refused <the old provider key>")
    refused = ur.post(PROVIDER + "/v1/complete", {"model": "small", "tokens": 1}, {"Authorization": "Bearer " + old})[0]
    ur.clear_state()
    working = [ur.post(f"{ur.BASE}/svc/{s}/complete", {"model": "small", "tokens": 5})[0] for s in SERVICES]
    ur.clear_state()
    print(f"old_key_refused_by_provider={refused} services_still_work={','.join(map(str, working))} "
          f"old_key_in_services_container={yes(scan['files_with_key'] or scan['env_has_key'])}")


PROBES = {"slow": probe_slow, "old-key-refused": probe_old_key_refused, "replay-table": probe_replay_table, "random-logs": probe_random_logs,
          "key-location": probe_key_location, "isolation": probe_isolation, "key-forms": key_forms, "credentials": probe_credentials,
          "allowlist": probe_allowlist, "cutoff": probe_cutoff, "alert": probe_alert, "alert-threshold": probe_alert_threshold,
          "parallel": probe_parallel, "large-call": probe_large_call}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in PROBES:
        sys.exit("usage: p13.py <" + "|".join(PROBES) + ">")
    PROBES[sys.argv[1]]()
    if sys.argv[1] in ("key-location", "credentials", "allowlist", "cutoff", "alert", "alert-threshold", "parallel", "large-call"):
        ur.clear_state()                      # leave an empty day behind, so a probe never leaves a service at its ceiling
