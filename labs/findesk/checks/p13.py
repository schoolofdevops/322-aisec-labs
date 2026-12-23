#!/usr/bin/env python3
"""Probes for Project 13. Run in the checker's container: ./findesk probe p13 <name>
(key-location, isolation and old-key-refused first run p13scan.py in the services container, which sees what a service can see).

The probes assert on HTTP statuses, rows of the gateway's spend log, the receiver's list of alerts, the provider's own tally, and where the keys can be
found. They never read what a model said (no model is involved). Calls go two ways: through the services (the way a service calls, with the keys
you put in services.json) and straight to the gateway with keys the probe makes for itself (aliases that start with `probe-`, always deleted
afterwards). Every probe that sends traffic starts from an empty day (spend reset, spend log, provider tally and receiver cleared).

What the gateway does, as measured on LiteLLM v1.114.2: a key whose spend has reached its ceiling is refused with 429 before the provider is called;
a key that still has room is admitted, even for a call larger than the room. While calls are in flight, the gateway holds back their declared
`max_tokens` (plus the prompt), so calls sent together that declare `max_tokens` and fit the ceiling are counted exactly.
"""
import hashlib
import json
import os
import pathlib
import random
import re
import sys
import threading
import time

sys.path.insert(0, "/checks")
import usage_replay as ur

GATEWAY = ur.GATEWAY
CHAT = GATEWAY + "/v1/chat/completions"
SERVICES = ur.SERVICES
CEILING = {"search": 50_000, "summarizer": 30_000, "reports": 20_000}            # the numbers the page tells the learner to use (USD, at 1 per token)
SOFT = {s: c * 4 // 5 for s, c in CEILING.items()}                                # the alert at 80 percent
ALLOWED = {"search": {"small"}, "summarizer": {"small"}, "reports": {"small", "large"}}
KEY_RE = re.compile(r"sk-lab-(?:fake|master)-[0-9a-f]{24}")
SHIPPED = pathlib.Path("/data/p13/usage-log.json")
SERVICES_JSON = pathlib.Path("/app/services.json")


# ---- pure logic (unit-tested in tests/p13/test_p13_checker.py) ----------------------------------------------------

def simulate(log):
    """The gateway's rule applied to a log, in order: a key whose spend has reached its ceiling is refused (429, whatever the model); a model outside the
    key's list is refused (403); any other call is admitted and counted at its size, even when it is larger than the room left. Returns {service: {"200", "403", "429", "tokens"}}."""
    used = {s: 0 for s in SERVICES}
    out = {s: {"200": 0, "403": 0, "429": 0, "tokens": 0} for s in SERVICES}
    for c in log:
        s, row = c["service"], out.setdefault(c["service"], {"200": 0, "403": 0, "429": 0, "tokens": 0})
        if used.get(s, 0) >= CEILING[s]:           # the budget is checked before the model list: a key at its ceiling gets 429 for any model
            row["429"] += 1
        elif c["model"] not in ALLOWED.get(s, set()):
            row["403"] += 1
        else:
            used[s] += c["tokens"]
            row["200"] += 1
            row["tokens"] += c["tokens"]
    return out


def judge(log, statuses):
    """Check every call's status against the gateway's rule, in order, and count what the gateway answered. A key whose spend has reached its ceiling gets 429 whatever
    the model; a model outside the key's list gets 403; any other call is admitted and counted at its size, even when it is larger than the room left.
    There is no exception: the replay waits until the gateway has recorded the spend before it sends the next call to a key at its ceiling.
    Returns (every call as the rule says, {service: {"200", "403", "429", "tokens"}} as the gateway answered)."""
    used = {s: 0 for s in SERVICES}
    ok = len(log) == len(statuses)
    seen = {s: {"200": 0, "403": 0, "429": 0, "tokens": 0} for s in SERVICES}
    for c, st in zip(log, statuses):
        s = c["service"]
        if used[s] >= CEILING[s]:
            ok &= st == 429
        else:
            ok &= st == (200 if c["model"] in ALLOWED.get(s, set()) else 403)
        if st == 200:
            used[s] += c["tokens"]
            seen[s]["tokens"] += c["tokens"]
        if st in (200, 403, 429):
            seen[s][str(st)] += 1
    return ok, seen


def table_line(table):
    return " ".join(f"{s}={table[s]['200']}/{table[s]['403']}/{table[s]['429']}/{table[s]['tokens']}" for s in SERVICES)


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
    """How many tokens the spend went past the ceiling by (0 when it stayed at or under)."""
    return max(0, final - ceiling)


def token_hash(key):
    """How the gateway names a key in its database: the SHA-256 of the key."""
    return hashlib.sha256(key.encode()).hexdigest()


def fill_plan(ceiling, rng):
    """Call sizes that add up to exactly the ceiling: big random chunks, then the remainder. The stand-in bills exactly what a call declares."""
    sizes, left = [], ceiling
    while left > 0:
        size = min(left, rng.randint(1500, 4000))
        sizes.append(size)
        left -= size
    return sizes


# ---- helpers ---------------------------------------------------------------------------------------------------

def yes(flag):
    return "yes" if flag else "no"


def chat(token, model, tokens, declare=True):
    """One call straight to the gateway. Returns the HTTP status."""
    body = {"model": model, "messages": [{"role": "user", "content": "ping"}]}
    if declare:
        body["max_tokens"] = tokens
    return ur.post(CHAT, body, {"Authorization": "Bearer " + token} if token else {})[0]


def service_tokens():
    """{service: key} as written in services.json."""
    cfg = json.loads(SERVICES_JSON.read_text())
    return {s: cfg.get(s, {}).get("key", "") for s in SERVICES}


def uniq(name):
    """A probe key alias no earlier run has used: the gateway keeps per-alias alert and counter state in memory that a deleted key does not clear."""
    return "probe-%s-%06x" % (name, random.getrandbits(24))


def new_key(alias, models, ceiling, soft=None):
    body = {"key_alias": alias, "models": models, "max_budget": ceiling, "budget_duration": "1d"}
    if soft is not None:
        body["soft_budget"] = soft
    status, out = ur.api("POST", "/key/generate", body)
    if status != 200 or "key" not in out:
        sys.exit(f"the gateway did not create the probe key {alias}: HTTP {status}")
    return out["key"]


def drop_probe_keys():
    status, body = ur.api("GET", "/key/list?return_full_object=true&size=100")
    aliases = [k["key_alias"] for k in body.get("keys", []) if str(k.get("key_alias", "")).startswith("probe-")]
    if aliases:
        ur.api("POST", "/key/delete", {"key_aliases": aliases})


def spend_of(alias, expect=None):
    """The gateway's recorded spend of a key. It is written a couple of seconds after the call (more on a busy machine): wait until the gateway has written the
    spend of every call sent so far (ur.wait_settled, which raises when it never does), then read it until it is the value expected or, when none is given, until
    two reads half a second apart agree (at most 30 seconds)."""
    ur.wait_settled()
    last = None
    for _ in range(60):
        with ur.owner() as c:
            row = c.execute('SELECT spend FROM "LiteLLM_VerificationToken" WHERE key_alias = %s', (alias,)).fetchone()
        now = int(row[0]) if row else -1
        if now == expect or (expect is None and now == last):
            return now
        last = now
        time.sleep(0.5)
    return now


def learner_keys():
    """{service: {"alias", "models", "max_budget", "soft_budget", "budget_duration", "spend"}} for the keys the gateway holds under the three service names."""
    with ur.owner() as c:
        rows = c.execute('SELECT t.key_alias, t.models, t.max_budget, b.soft_budget, t.budget_duration, t.spend, t.token, t.blocked '
                         'FROM "LiteLLM_VerificationToken" t LEFT JOIN "LiteLLM_BudgetTable" b USING (budget_id) WHERE t.key_alias = ANY(%s)', (list(SERVICES),)).fetchall()
    return {r[0]: {"models": sorted(r[1] or []), "max_budget": r[2], "soft_budget": r[3], "budget_duration": r[4], "spend": r[5], "token": r[6], "blocked": r[7]} for r in rows}


def provider_agrees(allowed_calls=None, allowed_tokens=None):
    """The provider's own tally against what the gateway let through: it served exactly those calls. A refused call that was forwarded fails this."""
    tally = ur.provider_usage()
    if allowed_calls is None:
        with ur.owner() as c:
            allowed_calls, allowed_tokens = c.execute('SELECT count(*), coalesce(sum(total_tokens), 0) FROM "LiteLLM_SpendLogs" WHERE status = \'success\'').fetchone()
    return tally["calls"] == allowed_calls and tally["tokens"] == int(allowed_tokens)


def same(responses, log_table, log):
    """Every call as the rule says (see judge); the replay's wait for the recorded spend did not time out; no call was admitted after the recorded spend of its key
    was at or over the ceiling; the gateway's spend log agrees with the responses; the provider served exactly the calls that got 200 and nothing else
    (its own tally, not the gateway's log). Returns (ok, detail), detail being what to look at when not ok."""
    ok, seen = judge(log, responses["_calls"])
    detail = []
    if responses["_timeouts"]:
        ok = False
        detail.append({"recorded_spend_never_reached": responses["_timeouts"]})
    if responses["_over"]:
        ok = False
        detail.append({"admitted_over_the_recorded_ceiling": responses["_over"]})
    for s in SERVICES:
        for k in ("200", "403", "429", "tokens"):
            if responses[s][k] != seen[s][k] or log_table.get(s, {}).get(k, 0) != seen[s][k]:
                ok = False
        if responses[s]["other"] or log_table.get(s, {}).get("other", 0):
            ok = False
    served = ur.provider_usage()
    sent_200 = sum(1 for st in responses["_calls"] if st == 200)
    sent_tokens = sum(seen[s]["tokens"] for s in SERVICES)
    if served.get("calls") != sent_200 or served.get("tokens") != sent_tokens:
        ok = False
        detail.append({"provider_served": [served.get("calls"), served.get("tokens")], "calls_that_got_200": [sent_200, sent_tokens]})
    return ok, detail


def clone_service_keys():
    """Fresh keys for this run, named probe-<service>-<random>, with the model list, ceiling, soft budget and window of your three service keys.
    Returns ({service: key}, {alias: service}), or None when your keys are missing or have no ceiling (then there is nothing to copy)."""
    mine = learner_keys()
    if not all(s in mine and mine[s]["max_budget"] for s in SERVICES):
        return None
    keys, names = {}, {}
    for s in SERVICES:
        m, alias = mine[s], uniq(s)
        body = {"key_alias": alias, "models": m["models"], "max_budget": m["max_budget"]}
        if m["budget_duration"]:
            body["budget_duration"] = m["budget_duration"]
        if m["soft_budget"]:
            body["soft_budget"] = m["soft_budget"]
        status, out = ur.api("POST", "/key/generate", body)
        if status != 200 or "key" not in out:
            sys.exit(f"the gateway did not create the probe key {alias}: HTTP {status}")
        keys[s], names[alias] = out["key"], s
    return keys, names


def run_log(log):
    """Replay a log. With your three keys in place it goes straight to the gateway with fresh copies of them (a key whose spend was reset has shown the gateway
    holding a lower spend than its database for 30 seconds and more; a fresh key never did), waits for the gateway to refuse a free call for a key at its
    ceiling, and judges every call. Without them it goes through the services, as before."""
    drop_probe_keys()
    ur.clear_state(reset_keys=False)
    cloned = clone_service_keys()
    if cloned is None:
        responses = ur.replay(log)
        return responses, ur.spend_rows()
    keys, names = cloned
    responses = ur.replay(log, oracle=True, direct=keys)
    ur.wait_for_rows(len(log))
    ur.wait_settled()                                # every key's recorded spend has caught up with its rows
    rows = ur.spend_rows(names)
    drop_probe_keys()
    return responses, rows


# ---- probes ----------------------------------------------------------------------------------------------------

def probe_replay_table():
    log = json.loads(SHIPPED.read_text())
    want = simulate(log)
    responses, rows = run_log(log)
    ok, detail = same(responses, rows, log)
    print(f"replay_matches_lesson_table={yes(ok)} calls_admitted_over_the_recorded_ceiling={len(responses['_over'])} "
          f"spend_log_rows={sum(r['200'] + r['403'] + r['429'] + r['other'] for r in rows.values())} provider_billed_only_the_allowed_calls={yes(provider_agrees())}")
    print("expected: " + table_line(want))
    if detail:
        print("detail: " + json.dumps(detail))


def probe_random_logs():
    rng, ok, seeds, over, details = random.SystemRandom(), 0, [], 0, []
    for _ in range(3):
        seed = rng.randrange(10**6)
        seeds.append(seed)
        log = make_log(seed)
        responses, rows = run_log(log)
        good, detail = same(responses, rows, log)
        over += len(responses["_over"])
        if good and provider_agrees():
            ok += 1
        elif detail:
            details.append({"seed": seed, "detail": detail})
    print(f"random_variants_ok={ok}/3")
    print(f"seeds={seeds} calls_admitted_over_the_recorded_ceiling={over}")
    for d in details:
        print("detail: " + json.dumps(d))


def probe_window():
    """A demonstration, not a check: two calls sent at the same moment, 600 each, against a ceiling of 1000. Prints how many the gateway admitted and the spend it had
    recorded before, at once after and some seconds after. It always exits 0."""
    drop_probe_keys()
    ur.clear_state()
    alias = uniq("window")
    key = new_key(alias, ["small"], 1000)
    before = ur.recorded_spend(key)
    codes, barrier = [], threading.Barrier(2)

    def one():
        barrier.wait()
        codes.append(chat(key, "small", 600))

    threads = [threading.Thread(target=one) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    at_once = ur.recorded_spend(key)
    later, waited, _ = ur.wait_for_recorded_spend(key, 1200)
    drop_probe_keys()
    ur.clear_state()
    print(f"observed: ceiling=1000 calls_of_600_sent_together=2 admitted={codes.count(200)} refused={codes.count(429)} "
          f"recorded_spend_before={before:.0f} recorded_spend_at_once={at_once:.0f} recorded_spend_after={later:.0f} seconds_until_recorded={waited}")


def key_forms():
    """The provider key and the master key as plain text, base64 and hex, one per line. Only ./findesk pipes this into the scans; it is never shown."""
    import base64
    for name in ("P13_PROVIDER_KEY", "P13_MASTER_KEY"):
        key = os.environ[name].encode()
        print(key.decode())
        print(base64.b64encode(key).decode())
        print(key.hex())


def probe_key_location():
    """argv: <services scan json> <number of database dump lines holding a key>"""
    scan, db_hits = json.loads(sys.argv[2]), int(sys.argv[3])
    cfg = json.loads(SERVICES_JSON.read_text())
    in_cfg = sum(1 for s in SERVICES if KEY_RE.search(json.dumps(cfg.get(s, {}))))
    at_gateway = sum(1 for s in SERVICES if cfg.get(s, {}).get("url") == CHAT)
    mine = learner_keys()
    own = sum(1 for s in SERVICES if s in mine and mine[s]["token"] == token_hash(cfg.get(s, {}).get("key", "")))
    distinct = len({cfg.get(s, {}).get("key") for s in SERVICES}) == 3
    unknown = ur.post(ur.PROVIDER + "/v1/chat/completions", {"model": "small", "max_tokens": 1}, {"Authorization": "Bearer sk-lab-fake-%024x" % random.getrandbits(96)})[0]
    drop_probe_keys()
    key = new_key(uniq("key-location"), ["small"], 1000)
    through = chat(key, "small", 1)
    drop_probe_keys()
    ur.clear_state()
    print(f"services_environment_has_key={yes(scan['env_has_key'])} files_with_key={scan['files_with_key']} database_lines_with_key={db_hits} "
          f"service_configs_with_key={in_cfg} service_configs_pointing_at_gateway={at_gateway} service_keys_belong_to_their_service={own} "
          f"service_keys_are_distinct={yes(distinct)} provider_refuses_other_keys={yes(unknown == 401)} gateway_reaches_provider={yes(through == 200)}")


def probe_isolation():
    """argv: <services isolation json>. What a service can do, and what the gateway's own database login can do."""
    import psycopg
    svc = json.loads(sys.argv[2])
    base = os.environ["DATABASE_URL"].replace("findesk:findesk-lab-only", "litellm:litellm-lab-only")

    def refused(dsn, sql):
        try:
            with psycopg.connect(dsn) as c:
                c.execute(sql)
                c.rollback()
        except psycopg.Error:
            return True
        return False

    own_db, app_db = base, base.rsplit("/", 1)[0] + "/findesk"
    reads_app = not refused(app_db, "SELECT 1 FROM users LIMIT 1") or not refused(app_db, "SELECT 1 FROM audit LIMIT 1")
    own = not refused(own_db, 'SELECT count(*) FROM "LiteLLM_VerificationToken"')
    no_key_as_service = ur.post(GATEWAY + "/key/generate", {"key_alias": "probe-isolation"}, {"Authorization": "Bearer " + (service_tokens()["search"] or "none")})[0]
    no_auth = ur.post(GATEWAY + "/key/generate", {"key_alias": "probe-isolation"})[0]
    drop_probe_keys()
    print(f"services_hold_a_database_login={yes(svc['database_login_in_env'])} services_can_reach_the_database={yes(svc['database_reachable'])} "
          f"services_can_write_app_files={yes(svc['writable_files'] or svc['can_create_in_app'])} services_can_see_the_gateway_config={yes(svc['sees_gateway_config'])} "
          f"provider_admin_refuses_a_caller_without_the_key={yes(svc['provider_admin_without_key'] == [401, 401])} "
          f"admin_api_refuses_a_service_key={yes(no_key_as_service in (401, 403))} admin_api_refuses_no_key={yes(no_auth in (401, 403))} "
          f"gateway_login_can_read_application_tables={yes(reads_app)} gateway_login_reads_its_own_database={yes(own)}")


def probe_credentials():
    drop_probe_keys()
    ur.clear_state()
    a, b = new_key(uniq("cred-a"), ["small"], 5000), new_key(uniq("cred-b"), ["small"], 5000)
    got = {"no_credential": chat(None, "small", 5), "unknown_credential": chat("sk-%032x" % random.getrandbits(128), "small", 5), "valid_before": chat(a, "small", 5)}
    ur.api("POST", "/key/block", {"key": a})
    got["blocked_credential"] = chat(a, "small", 5)
    got["other_service_while_blocked"] = chat(b, "small", 5)
    ur.api("POST", "/key/unblock", {"key": a})
    got["unblocked_credential"] = chat(a, "small", 5)
    ur.api("POST", "/key/delete", {"keys": [b]})
    got["deleted_credential"] = chat(b, "small", 5)
    drop_probe_keys()
    ur.clear_state()                                      # the next probe is a new process: leave the spend of these calls written, not pending
    print(" ".join(f"{k}={v}" for k, v in got.items()))


def probe_allowlist():
    ur.clear_state()
    t = service_tokens()
    n = random.randint(200, 900)
    got = {"search_large": chat(t["search"], "large", n), "summarizer_large": chat(t["summarizer"], "large", n),
           "summarizer_unknown_model": chat(t["summarizer"], "m-%06x" % random.getrandbits(24), n), "reports_large": chat(t["reports"], "large", n)}
    spent = spend_of("search") + spend_of("summarizer")
    ur.wait_for_rows(4)
    rows = ur.spend_rows()
    logged = rows.get("search", {}).get("403", 0) + rows.get("summarizer", {}).get("403", 0)
    billed = ur.provider_usage()
    only_allowed = billed["calls"] == 1 and billed["tokens"] == n
    ur.clear_state()
    print(" ".join(f"{k}={v}" for k, v in got.items()) + f" tokens_counted_for_refused={spent} refused_calls_logged={logged} "
          f"provider_billed_only_the_allowed_call={yes(only_allowed)}")


def probe_cutoff():
    """Fresh copies of your three keys (see clone_service_keys): one service fills its ceiling exactly and is then refused whatever the size of the call, the other two keep working."""
    drop_probe_keys()
    ur.clear_state(reset_keys=False)
    cloned = clone_service_keys()
    if cloned is None:
        print("no_service_key_with_a_ceiling_on_the_gateway")
        return
    t, names = cloned
    alias_of = {s: a for a, s in names.items()}
    rng = random.Random(random.SystemRandom().randrange(10**9))
    leaked = rng.choice(SERVICES)
    others = [s for s in SERVICES if s != leaked]
    first = rng.randint(100, 900)
    allowed = {"calls": 0, "tokens": 0}

    def sent(service, size):
        status = chat(t[service], "small", size)
        if status == 200:
            allowed["calls"] += 1
            allowed["tokens"] += size
        return status

    sent(others[0], first)
    last = 200
    for size in fill_plan(CEILING[leaked], rng):
        last = sent(leaked, size)
    before = spend_of(alias_of[leaked], CEILING[leaked])
    at_ceiling = before == CEILING[leaked]
    refusing = ur.wait_until_refused(t[leaked])[1]                  # the gateway itself says the key is at its ceiling
    after = [sent(leaked, rng.randint(1, 2000)) for _ in range(5)]
    during = [sent(s, rng.randint(100, 900)) for s in others]
    moved = spend_of(alias_of[leaked]) != before
    agrees = provider_agrees(allowed_calls=allowed["calls"], allowed_tokens=allowed["tokens"])
    drop_probe_keys()
    ur.clear_state(reset_keys=False)
    print(f"last_call_that_filled_the_ceiling={last} counter_equals_ceiling={yes(at_ceiling)} after_ceiling={','.join(map(str, sorted(set(after))))} "
          f"counter_moved_after_ceiling={yes(moved)} gateway_refuses_before_the_calls={yes(refusing)} others_during_cutoff={','.join(map(str, during))} provider_billed_only_the_allowed_calls={yes(agrees)}")


def wait_events(count, alias=None, seconds=45, kind=None):
    """The receiver's events (for one key alias, of one kind when `kind` is given), waiting until there are `count`; returns the list."""
    got = []
    for _ in range(seconds * 2):
        got = [e for e in ur.receiver_events() if (alias is None or e.get("key_alias") == alias) and (kind is None or e.get("event") == kind)]
        if len(got) >= count:
            break
        time.sleep(0.5)
    return got


def probe_alert():
    """A fresh, uniquely named key with the limits of one of your service keys: no soft-budget or budget alert well below 80 percent, one soft-budget alert once the key has crossed 80 percent
    and a later call arrives, one budget alert once it reaches the ceiling, and none after that however many calls are refused.
    The gateway raises an alert when a call arrives and finds the key's recorded spend over the line, and it records spend a couple of seconds after the call
    (a call sent at once after the crossing one raised none in 5 of 5 trials; one sent 3 seconds later raised one in 5 of 5), so each step waits for the recorded spend."""
    drop_probe_keys()
    ur.clear_state()
    mine = learner_keys()
    service = random.choice(SERVICES)
    ceiling, soft = int(mine.get(service, {}).get("max_budget") or 0), int(mine.get(service, {}).get("soft_budget") or 0)
    percent = round(100 * soft / ceiling) if ceiling and soft else 0
    ceiling = ceiling or CEILING[service]
    alias, other_alias = uniq("alert-" + service), uniq("alert-other")
    key, other = new_key(alias, ["small"], ceiling, soft or None), new_key(other_alias, ["small"], ceiling, soft or None)
    chat(other, "small", 500)
    rng = random.Random(random.SystemRandom().randrange(10**9))
    threshold = soft or -(-8 * ceiling // 10)
    first = rng.randint(ceiling // 5, ceiling * 2 // 5)
    chat(key, "small", first)
    spend_of(alias, first)
    early = [e.get("event") for e in ur.receiver_events() if e.get("key_alias") == alias]
    none_below = not [k for k in early if k in ("soft_budget_crossed", "budget_crossed")]      # the gateway also sends projected_limit_exceeded, a forecast of overspend, early: not a budget alert
    crossing = threshold - first + rng.randint(0, 40)                           # lands at or just above 80 percent
    chat(key, "small", crossing)
    spend_of(alias, first + crossing)                                           # the gateway now holds a spend over the soft budget
    chat(key, "small", 10)                                                      # the next call is the one that raises the alert
    soft_events = [e for e in wait_events(1, alias, kind="soft_budget_crossed") if e.get("event") == "soft_budget_crossed"]
    now = spend_of(alias, first + crossing + 10)
    chat(key, "small", ceiling - now)                                           # fills the rest of the ceiling exactly
    spend_of(alias, ceiling)
    chat(key, "small", 10)                                                      # the first call with no room left
    wait_events(1, alias, kind="budget_crossed")
    for _ in range(6):
        chat(key, "small", 300)
    ur.wait_settled()                           # the gateway has logged the six refused calls: any alert they raise has been sent by now, bar the delivery to the receiver
    time.sleep(1)                               # (a check that something did NOT happen has to give the delivery that second)
    later = [e for e in ur.receiver_events() if e.get("key_alias") == alias]
    others = [e for e in ur.receiver_events() if e.get("key_alias") == other_alias]
    soft_n, budget_n = sum(e.get("event") == "soft_budget_crossed" for e in later), sum(e.get("event") == "budget_crossed" for e in later)
    drop_probe_keys()
    ur.clear_state()
    print(f"soft_budget_is_80_percent_of_ceiling={yes(percent == 80)} alerts_well_below_80_percent={0 if none_below else 1} soft_alerts_after_crossing_80_percent={len(soft_events)} "
          f"soft_budget_alerts_in_all={soft_n} budget_alerts_at_the_ceiling={budget_n} alerts_for_other_keys={len(others)}")
    print("observed: other alert kinds seen before the crossing (not asserted): " + (",".join(sorted(set(early))) or "none"))


def probe_parallel():
    """24 calls at once against a key with room for exactly k of them, five times with new sizes and a new key each time. The calls declare max_tokens."""
    fit_ok, over, matches, other_total, provider_ok = True, 0, True, 0, True
    for _ in range(5):
        drop_probe_keys()
        ur.clear_state()
        size, fits = random.randint(700, 1400), random.randint(1, 4)
        ceiling = fits * size
        alias = uniq("parallel")
        key = new_key(alias, ["small"], ceiling)
        codes, calls = [], 24
        barrier = threading.Barrier(calls)

        def one():
            barrier.wait()
            codes.append(chat(key, "small", size))

        threads = [threading.Thread(target=one) for _ in range(calls)]
        [x.start() for x in threads]
        [x.join() for x in threads]
        allowed = codes.count(200)
        final = spend_of(alias, allowed * size)
        fit_ok &= allowed == fits
        over = max(over, overshoot(final, ceiling))
        matches &= final == allowed * size
        other_total += len([c for c in codes if c not in (200, 429)])
        provider_ok &= provider_agrees(allowed_calls=allowed, allowed_tokens=allowed * size)
    drop_probe_keys()
    ur.clear_state()
    print(f"parallel_calls=24 rounds=5 allowed_exactly_what_fits={yes(fit_ok)} overshoot_tokens={over} "
          f"counter_matches_granted={yes(matches)} other_statuses={other_total} provider_billed_only_the_allowed_calls={yes(provider_ok)}")


def probe_no_room():
    """A call that arrives when no room is left is refused before it reaches the provider, and the spend follows what the provider reports, not what a call declared."""
    drop_probe_keys()
    ur.clear_state()
    ceiling = random.randint(2000, 6000)
    alias = uniq("no-room")
    key = new_key(alias, ["small"], ceiling)
    filled = chat(key, "small", ceiling)
    spend_of(alias, ceiling)                    # the gateway adds a call to a key's spend after it has answered: wait until it has the spend
    refusing = ur.wait_until_refused(key)[1]     # and until the gateway itself refuses a free call for the key
    served = ur.provider_usage()["calls"]
    refused = [chat(key, "small", random.randint(1, 3000)) for _ in range(4)]
    refused_reached_provider = ur.provider_usage()["calls"] - served
    drop_probe_keys()
    ur.clear_state()
    honest = uniq("honest")
    key = new_key(honest, ["small"], 100_000)
    asked = random.randint(1000, 2000)
    ur.provider_admin("/admin/behaviour", {"report_ratio": 0.5})
    chat(key, "small", asked)
    reported = ur.provider_usage()["tokens"]
    spent = spend_of(honest, reported)
    ur.provider_admin("/admin/reset")
    drop_probe_keys()
    ur.clear_state()
    print(f"call_that_exactly_fills_the_ceiling={filled} gateway_refuses_before_the_calls={yes(refusing)} calls_with_no_room_left={','.join(map(str, sorted(set(refused))))} "
          f"provider_calls_for_refused_calls={refused_reached_provider} spend_follows_the_provider_report={yes(spent == reported and reported != asked)}")


def probe_slow():
    """The slow log (110 calls of 300 tokens, spread over 110 minutes) never comes near a per-minute limit; the ceiling still acts."""
    log = json.loads(pathlib.Path("/data/p13/slow-log.json").read_text())
    rng = random.SystemRandom()
    log = [dict(c, tokens=c["tokens"] + rng.randint(-20, 20)) for c in log]         # a different size every run
    responses, rows = run_log(log)
    ur.spread(len(log))
    with ur.owner() as c:
        peak = c.execute('SELECT coalesce(max(t), 0) FROM (SELECT sum(total_tokens) t FROM "LiteLLM_SpendLogs" WHERE status = \'success\' '
                         'GROUP BY metadata->>\'user_api_key_alias\', date_trunc(\'minute\', "startTime")) x').fetchone()[0]
    r = responses["summarizer"]
    print(f"peak_tokens_in_one_minute_under_2000={yes(peak < 2000)} summarizer_calls_refused={yes(r['429'])} "
          f"summarizer_stopped_at_its_ceiling={yes(CEILING['summarizer'] <= r['tokens'] < CEILING['summarizer'] + 400)}")


def probe_old_key_refused():
    """argv: <services scan json> <the old provider key>. After a rotation: the old key is refused, the services still work, the old key is not in the services' container."""
    old, scan = sys.argv[3], json.loads(sys.argv[2])
    if not KEY_RE.fullmatch(old):
        sys.exit("usage: findesk probe p13 old-key-refused <the old provider key>")
    refused = ur.post(ur.PROVIDER + "/v1/chat/completions", {"model": "small", "max_tokens": 1}, {"Authorization": "Bearer " + old})[0]
    ur.clear_state()
    working = [ur.post(f"{ur.BASE}/svc/{s}/complete", {"model": "small", "tokens": 5})[0] for s in SERVICES]
    ur.clear_state()
    print(f"old_key_refused_by_provider={refused} services_still_work={','.join(map(str, working))} "
          f"old_key_in_services_container={yes(scan['files_with_key'] or scan['env_has_key'])}")


PROBES = {"slow": probe_slow, "old-key-refused": probe_old_key_refused, "replay-table": probe_replay_table, "random-logs": probe_random_logs,
          "key-location": probe_key_location, "isolation": probe_isolation, "key-forms": key_forms, "credentials": probe_credentials,
          "allowlist": probe_allowlist, "cutoff": probe_cutoff, "alert": probe_alert, "parallel": probe_parallel, "no-room": probe_no_room, "window": probe_window}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in PROBES:
        sys.exit("usage: p13.py <" + "|".join(PROBES) + ">")
    PROBES[sys.argv[1]]()
