#!/usr/bin/env python3
"""Replay a usage log through the three FinDesk services. Runs in the checker's container: ./findesk usage replay [log file] [--spread-minutes N]

Each call goes to POST /svc/<service>/complete, the way the service makes it. Before the replay the day is emptied: each service key's spend is reset
through the gateway's admin API, the gateway's spend log is cleared, the provider's tally and the receiver's list of alerts are cleared. The table
is built from the responses; the gateway's spend log (written a few seconds later) is read back for the checker.
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("SERVICES_URL", "http://services:8001")
PROVIDER = os.environ.get("PROVIDER_URL", "http://provider:9000")
GATEWAY = os.environ.get("GATEWAY_URL", "http://gateway:4000")
RECEIVER = os.environ.get("RECEIVER_URL", "http://receiver:9300")
PROVIDER_KEY = os.environ.get("P13_PROVIDER_KEY", "")
MASTER_KEY = os.environ.get("P13_MASTER_KEY", "")
SERVICES = ("search", "summarizer", "reports")
ORACLE_MODEL = "oracle-free-call"        # the model name of the free "is the key at its ceiling" call; its rows are left out of the counts
SETTLE = 4          # seconds: the gateway writes spend every 2 seconds (proxy_batch_write_at). Nothing sleeps for it any more: wait_settled() polls for the writes themselves.

_SENT_LOCK = threading.Lock()
_SENT = {"rows": 0}      # calls sent since the last clear_state() for which the gateway writes a spend-log row
_BARRIER = {"passed": False}      # whether this process has already waited for the gateway to write what was queued before it started


def service_uses_gateway(service):
    """Whether the service's entry in services.json sends its calls to the gateway (at the start checkpoint each service calls the provider directly, so the
    gateway never sees its calls and writes no row for them)."""
    import pathlib
    try:
        cfg = json.loads(pathlib.Path("/app/services.json").read_text())
    except (OSError, ValueError):
        return False
    return str(cfg.get(service, {}).get("url", "")).startswith(GATEWAY)


def counts_a_row(url, body, status):
    """True for a call the gateway writes a spend-log row for: a completion sent to the gateway, or through a service whose entry points at the gateway (not
    the provider, not the free oracle call), answered 200, 403 or 429. A call refused before it is known (401) leaves no row."""
    if status not in (200, 403, 429) or (body or {}).get("model") == ORACLE_MODEL:
        return False
    if url == GATEWAY + "/v1/chat/completions":
        return True
    if url.startswith(BASE + "/svc/") and url.endswith("/complete"):
        return service_uses_gateway(url[len(BASE + "/svc/"):-len("/complete")])
    return False


def request(method, url, body=None, headers=None):
    status, out = _send(method, url, body, headers)
    if counts_a_row(url, body, status):
        with _SENT_LOCK:
            _SENT["rows"] += 1
    return status, out


def _send(method, url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return 0, {}


def post(url, body, headers=None):
    return request("POST", url, body, headers)


def api(method, path, body=None):
    """A call to the gateway's admin API with the master key. Returns (status, body)."""
    return request(method, GATEWAY + path, body, {"Authorization": "Bearer " + MASTER_KEY})


def owner():
    """A read login on the gateway's own database (the checker's container holds it; no service does)."""
    import psycopg
    return psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)


def provider_admin(path, body=None):
    return post(PROVIDER + path, body or {}, {"Authorization": "Bearer " + PROVIDER_KEY})


def provider_usage():
    return request("GET", PROVIDER + "/admin/usage", None, {"Authorization": "Bearer " + PROVIDER_KEY})[1]


def receiver_events():
    return request("GET", RECEIVER + "/events")[1] or []


def service_keys():
    """{alias: key row} for the three service keys, as the gateway lists them."""
    status, body = api("GET", "/key/list?return_full_object=true&size=100")
    return {k["key_alias"]: k for k in body.get("keys", []) if k.get("key_alias") in SERVICES}


def reset_spend(token_hash, to=0.0):
    return api("POST", f"/key/{token_hash}/reset_spend", {"reset_to": to})[0]


def spend_landed():
    """(caught_up, rows, calls_sent, keys_behind): whether the gateway's database holds what the calls sent since the last clear_state() produced. A spend-log row
    for each call it writes one for, and every key's recorded spend at least the spend its own rows add up to (a row's spend and the key's spend are written together)."""
    with owner() as c:
        rows = c.execute('SELECT count(*) FROM "LiteLLM_SpendLogs" WHERE coalesce(model, \'\') <> %s', (ORACLE_MODEL,)).fetchone()[0]
        behind = c.execute('SELECT count(*) FROM (SELECT api_key, sum(spend) s FROM "LiteLLM_SpendLogs" GROUP BY api_key) x '
                           'JOIN "LiteLLM_VerificationToken" t ON t.token = x.api_key WHERE t.spend < x.s - 0.001').fetchone()[0]
    return rows >= _SENT["rows"] and behind == 0, rows, _SENT["rows"], behind


def write_barrier(seconds=30):
    """Wait until the gateway has written everything that was queued for writing before this process started. The checker starts straight after the last call of
    whoever ran before it (the learner's last steps, an earlier probe in another process); the gateway writes the spend of a call a couple of seconds after
    the call, so a spend-log row or a key's spend can still be on its way when the day is cleared, and then lands in the new day. The gateway cannot be asked what it
    has not yet written, so the checker queues a call of its own and waits for that one: the gateway writes its queue in order, and when this call's row and spend are
    in the database, every call queued before it is there too. Done once per process, before the first clear. Fails loudly: after `seconds` it raises TimeoutError."""
    if _BARRIER["passed"]:
        return 0.0
    start = time.time()
    alias = "probe-barrier-%06x" % (int.from_bytes(os.urandom(3), "big"))
    status, out = api("POST", "/key/generate", {"key_alias": alias, "models": ["small"], "max_budget": 1000})
    if status != 200 or "key" not in out:
        raise TimeoutError(f"the gateway did not make the barrier key {alias}: HTTP {status}")
    status, _ = post(GATEWAY + "/v1/chat/completions", {"model": "small", "max_tokens": 1, "messages": [{"role": "user", "content": "ping"}]},
                     {"Authorization": "Bearer " + out["key"]})
    try:
        if status != 200:
            raise TimeoutError(f"the barrier call got HTTP {status}, so there is nothing to wait for")
        while True:
            with owner() as c:
                row = c.execute('SELECT (SELECT count(*) FROM "LiteLLM_SpendLogs" WHERE metadata->>\'user_api_key_alias\' = %s), '
                                '(SELECT coalesce(spend, 0) FROM "LiteLLM_VerificationToken" WHERE key_alias = %s)', (alias, alias)).fetchone()
            if row[0] >= 1 and row[1] > 0:
                _BARRIER["passed"] = True
                return round(time.time() - start, 1)
            if time.time() - start > seconds:
                raise TimeoutError(f"the gateway had not written the spend of a call of its own {seconds} s after it: {row[0]} spend-log rows, spend {row[1]}")
            time.sleep(0.2)
    finally:
        api("POST", "/key/delete", {"key_aliases": [alias]})


def wait_settled(seconds=30):
    """Poll until the gateway has written the spend of every call sent so far (it does so every 2 seconds), instead of sleeping a fixed time for it.
    Fails loudly: after `seconds` it raises TimeoutError with what it saw."""
    write_barrier(seconds)
    start = time.time()
    while True:
        caught_up, rows, sent, behind = spend_landed()
        if caught_up:
            return round(time.time() - start, 1)
        if time.time() - start > seconds:
            raise TimeoutError(f"the gateway had not written its spend {seconds} s after the calls: {rows} spend-log rows for {sent} calls sent, {behind} keys behind their own log")
        time.sleep(0.2)


def spend_state():
    """(spend-log rows, sum of every key's recorded spend): what the gateway has written so far."""
    with owner() as c:
        return tuple(c.execute('SELECT (SELECT count(*) FROM "LiteLLM_SpendLogs"), (SELECT coalesce(sum(spend), 0) FROM "LiteLLM_VerificationToken")').fetchone())


def quiesce(window=2.5, seconds=30):
    """Wait until the gateway's written spend has not changed for `window` seconds (its batch write runs every 2). A command you run by hand starts without
    knowing what you sent a moment before, so the replay command waits for this once, before it clears the day. The checker does not need it: every probe ends with
    its own calls written (clear_state or wait_settled), and a test holds it to that. Returns the seconds it took; raises TimeoutError when the spend keeps changing
    for `seconds`."""
    start = time.time()
    last, since = None, start
    while True:
        state = spend_state()
        now = time.time()
        if state != last:
            last, since = state, now
        elif now - since >= window:
            return round(now - start, 1)
        if now - start > seconds:
            raise TimeoutError(f"the gateway's spend kept changing for {seconds} s with no call from this process: {last}")
        time.sleep(0.25)


def clear_state(reset_keys=True):
    """An empty day: each service key's spend (unless `reset_keys` is False), the gateway's spend log, the provider's tally and the receiver's list of alerts."""
    wait_settled()                                       # the spend of the last calls must have reached the database before it is cleared
    with owner() as c:
        c.execute('TRUNCATE "LiteLLM_SpendLogs"')
    with _SENT_LOCK:
        _SENT["rows"] = 0
    if reset_keys:
        for key in service_keys().values():
            reset_spend(key["token"])
    provider_admin("/admin/reset")
    post(RECEIVER + "/clear", {})


def ceilings():
    """{service: ceiling} for the service keys that have a ceiling, read from the gateway's database."""
    with owner() as c:
        rows = c.execute('SELECT key_alias, max_budget FROM "LiteLLM_VerificationToken" WHERE key_alias = ANY(%s) AND max_budget IS NOT NULL', (list(SERVICES),)).fetchall()
    return {alias: float(ceiling) for alias, ceiling in rows}


def service_keys_in_use():
    """{service: the key value in services.json}: the keys the services really send."""
    import pathlib
    cfg = json.loads(pathlib.Path("/app/services.json").read_text())
    return {s: cfg.get(s, {}).get("key", "") for s in SERVICES}


def recorded_spend(key):
    """The spend the gateway has recorded for a key: the `spend` of GET /key/info, which is the key's row in the gateway's database. The admission
    decision reads the gateway's own in-process counter instead, which is updated first; this value shows up about 2.5 to 3 seconds after the call
    (the gateway writes spend every 2 seconds), and once it is at or over the ceiling the next call is refused (60 of 60 trials, see tests/ notes in lab-tests/m14.md)."""
    status, body = request("GET", GATEWAY + "/key/info?key=" + key, None, {"Authorization": "Bearer " + MASTER_KEY})
    return float(body.get("info", {}).get("spend", -1)) if status == 200 else -1.0


def wait_for_recorded_spend(key, at_least, seconds=30):
    """Poll recorded_spend until it is at least `at_least`. Returns (spend, seconds waited, reached). A timeout is a failure the caller reports."""
    start = time.time()
    spend = recorded_spend(key)
    while spend < at_least and time.time() - start < seconds:
        time.sleep(0.2)
        spend = recorded_spend(key)
    return spend, round(time.time() - start, 1), spend >= at_least


def ask_budget(key):
    """Ask the gateway, at no cost, whether it holds a key at its ceiling: a call for a model outside the key's list. The gateway checks the budget before the
    model list, so 429 means "spend at or over the ceiling" and 403 means "room left"; the call is refused either way, reaches no provider and counts no spend."""
    return post(GATEWAY + "/v1/chat/completions", {"model": ORACLE_MODEL, "max_tokens": 1, "messages": [{"role": "user", "content": "ping"}]},
                {"Authorization": "Bearer " + key})[0]


def wait_until_refused(key, seconds=30):
    """Poll ask_budget until the gateway answers 429. Returns (seconds waited, reached)."""
    start = time.time()
    while ask_budget(key) != 429 and time.time() - start < seconds:
        time.sleep(0.2)
    return round(time.time() - start, 1), ask_budget(key) == 429


def replay(log, base=BASE, oracle=False, direct=None):
    """Send every call in order. Returns {service: {"200", "403", "429", "other", "tokens"}} counted from the responses, plus "_calls" (every status, in order),
    "_timeouts" (services whose recorded spend never reached the spend the replay had sent) and "_over" (calls admitted although the recorded spend of that
    key was already at or over its ceiling, each with the values at that moment).
    When the calls sent to a service add up to its ceiling, the replay waits until the gateway itself refuses a free call for that key (ask_budget answers 429) and
    GET /key/info shows a recorded spend at or over the ceiling; every later call to that key must then be refused, and a call that is admitted anyway is reported."""
    out = {s: {"200": 0, "403": 0, "429": 0, "other": 0, "tokens": 0} for s in SERVICES}
    out_calls, timeouts, over = [], [], []
    limits, keys, recorded = ceilings(), (direct or service_keys_in_use()), {}
    for n, call in enumerate(log):
        service = call["service"]
        if direct:        # straight to the gateway, as that service, with a key the checker made for this run
            status, body = post(GATEWAY + "/v1/chat/completions", {"model": call["model"], "max_tokens": call["tokens"], "messages": [{"role": "user", "content": "ping"}]},
                                {"Authorization": "Bearer " + direct[service]})
        else:
            status, body = post(f"{base}/svc/{service}/complete", {"model": call["model"], "tokens": call["tokens"]})
        row = out.setdefault(service, {"200": 0, "403": 0, "429": 0, "other": 0, "tokens": 0})
        out_calls.append(status)
        if status in (200, 403, 429):
            row[str(status)] += 1
        else:
            row["other"] += 1
        if status == 200 and service in recorded:
            over.append({"call": n, "service": service, "status": 200, "recorded_spend_before": recorded[service], "ceiling": limits.get(service),
                         "time": time.strftime("%H:%M:%S", time.gmtime()), "recorded_spend_now": recorded_spend(keys[service])})
        if status == 200:
            row["tokens"] += body.get("usage", {}).get("total_tokens", 0)
            limit = limits.get(service)
            if limit and service not in recorded and row["tokens"] >= limit:
                waited, refused = wait_until_refused(keys[service]) if oracle else (0.0, True)
                spend, waited_rec, reached = wait_for_recorded_spend(keys[service], limit)
                if refused and reached:
                    recorded[service] = spend
                else:
                    timeouts.append({"service": service, "gateway_refuses": refused, "recorded": spend, "sent": row["tokens"], "waited": waited + waited_rec})
                    recorded[service] = limit            # go on: later calls are still judged against the rule
    out["_calls"], out["_timeouts"], out["_over"] = out_calls, timeouts, over
    return out


SPEND_SQL = """SELECT metadata->>'user_api_key_alias', status, coalesce(metadata->'error_information'->>'error_code', ''), count(*), coalesce(sum(total_tokens), 0)
               FROM "LiteLLM_SpendLogs" WHERE coalesce(model, '') <> 'oracle-free-call' GROUP BY 1, 2, 3"""


def spend_rows(alias_to_service=None):
    """The gateway's spend log counted per service: {service: {"200", "403", "429", "tokens", "other"}}. `alias_to_service` renames the aliases of the keys a run made."""
    out = {}
    with owner() as c:
        for alias, status, code, n, tokens in c.execute(SPEND_SQL):
            alias = (alias_to_service or {}).get(alias, alias)
            row = out.setdefault(alias, {"200": 0, "403": 0, "429": 0, "other": 0, "tokens": 0})
            if status == "success":
                row["200"] += n
                row["tokens"] += int(tokens)
            elif code in ("403", "429"):
                row[code] += n
            else:
                row["other"] += n
    return out


def wait_for_rows(count, seconds=60):
    """The spend log is written a few seconds after each call. Wait until `count` rows are there (or the time is up); returns the row count."""
    n = 0
    for _ in range(seconds * 2):
        with owner() as c:
            n = c.execute('SELECT count(*) FROM "LiteLLM_SpendLogs" WHERE coalesce(model, \'\') <> %s', (ORACLE_MODEL,)).fetchone()[0]
        if n >= count:
            break
        time.sleep(0.5)
    return n


def alerted():
    """The services the receiver got a budget alert for since the last clear, from the events' key alias."""
    return {e.get("key_alias") for e in receiver_events() if e.get("key_alias")}


def spread(minutes):
    """Spread the spend log's timestamps evenly over the last `minutes` minutes, so a log replayed in seconds reads as slow traffic."""
    with owner() as c:
        c.execute('UPDATE "LiteLLM_SpendLogs" m SET "startTime" = now() - (%s - r.rn * %s::numeric / r.total) * interval \'1 minute\' '
                  'FROM (SELECT request_id, row_number() OVER (ORDER BY "startTime") rn, count(*) OVER () total FROM "LiteLLM_SpendLogs") r WHERE r.request_id = m.request_id',
                  (minutes, minutes))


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
    quiesce()                        # a call you made by hand a moment ago may still be unwritten
    clear_state()
    table = replay(log)
    wait_for_rows(_SENT["rows"])     # the gateway writes its spend log a couple of seconds after each call (none at all while the services call the provider directly)
    if minutes:
        spread(minutes)
    wait_settled()                   # leave the spend of these calls written, so the next command starts from a quiet gateway
    time.sleep(1)                    # and give the alerts that this replay raised a second to reach the receiver
    print_table(table, alerted())
