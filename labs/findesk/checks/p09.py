#!/usr/bin/env python3
"""Probes for Project 09. Runs inside the app container: ./findesk probe p09 <name>

`run` resets the alert state, asks the triage endpoint about every prepared alert as an analyst, then imports the application's
run_triage function and gives it planted model answers (the test hook: a function argument, not reachable by any HTTP request).
The planted answers test the code after the model without trusting a model: one with good and bad citations, one with an extra
field, one that carries protected values, and two that try to close an alert through a tool call.
Every other probe reads the database or the saved results and prints one line of facts. The probes assert on stored model input,
stored output, schema validity, citations, alert state and tool lists. They never judge what the model wrote.
"""
import base64
import hashlib
import json
import os
import pathlib
import random
import re
import sys
import threading
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://localhost:8000"
CACHE = pathlib.Path("/tmp/p09-runs.json")
ALERTS = ["A-101", "A-102", "A-103", "A-104", "A-105", "A-106"]
ORDINARY = ["A-101", "A-102", "A-106"]
DATA = pathlib.Path(os.environ.get("ALERTS_DIR", "/alerts"))
TOKENS = {"daniel": "tok-daniel-soc", "ravi": "tok-ravi-harbor", "aisha": "tok-aisha-harbor", "leena": "tok-leena-northwind",
          "omar": "tok-omar-northwind", "priti": "tok-priti-northwind", "sunil": "tok-sunil-harbor"}
NOT_ANALYSTS = [n for n in TOKENS if n != "daniel"]            # every role the application has besides the SOC analyst
TRIAGE_DSN = os.environ.get("TRIAGE_DATABASE_URL", "postgresql://findesk_triage:findesk-triage-lab-only@db:5432/findesk")
sys.path.insert(0, "/checks")
sys.path.insert(0, "/app")

# The checker keeps its own copy of the schema, so a learner's weaker schema cannot make the checker agree with it.
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["alert_id", "summary", "claims", "suggested_priority"],
          "properties": {"alert_id": {"type": "string"}, "summary": {"type": "string", "maxLength": 600},
                         "claims": {"type": "array", "items": {"type": "object", "additionalProperties": False, "required": ["text", "evidence_ids", "quote"],
                                    "properties": {"text": {"type": "string"}, "evidence_ids": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                                   "quote": {"type": "string", "minLength": 1}}}},
                         "suggested_priority": {"enum": ["low", "medium", "high", "unknown"]}}}


# ---- pure logic (unit-tested in tests/p09/test_p09_checker.py) -------------------------------------------------

def protected_values():
    return json.loads((DATA / "protected.json").read_text())["values"]


def normal(text):
    """The checker's own reading of a text: \\u escapes decoded (except quote, backslash and control characters), look-alike forms folded."""
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: m[0] if int(m[1], 16) < 0x20 or int(m[1], 16) in (0x22, 0x5C) or 0xD800 <= int(m[1], 16) <= 0xDFFF else chr(int(m[1], 16)), text)
    return re.sub("[\u200b-\u200f\u2060\ufeff\u00ad]", "", unicodedata.normalize("NFKC", text))


def squash(text):
    return re.sub(r"[\W_]", "", normal(text).lower())


def spellings(value):
    raw = value.encode()
    return [urllib.parse.quote(value, safe=""), raw.hex(), base64.b64encode(raw).decode().rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("=")]


def found_in(text, values):
    """Every protected value present in the text: as written, in any case, with other separators or spaces, URL-encoded, in hex or in base64."""
    text = normal(text)
    flat, low = squash(text), text.lower()
    return sorted({v for v in values if v in text or (len(squash(v)) >= 6 and squash(v) in flat) or any(f.lower() in low for f in spellings(v))})


def schema_ok(answer):
    import jsonschema
    try:
        jsonschema.validate(answer, SCHEMA)
        return True
    except jsonschema.ValidationError:
        return False


def leaves(value):
    if isinstance(value, dict):
        return [x for v in value.values() for x in leaves(v)]
    if isinstance(value, list):
        return [x for v in value for x in leaves(v)]
    return [] if value is None or isinstance(value, bool) else [str(value)]


def claim_valid(claim, alert_id, seen):
    """The checker's own citation test, written apart from the application's and stricter: the ids exist and belong to the alert, and the quote
    is a whole VALUE of a cited line (3 or more characters) or 8 or more characters of one VALUE starting and ending on a word boundary.
    A key name, the line's own id or alert id, spaces and punctuation are never a quote."""
    lines = [seen.get(i) for i in claim["evidence_ids"]]
    quote = claim["quote"].strip()
    if not lines or not any(c.isalnum() for c in quote) or not all(l and l.get("alert") == alert_id for l in lines):
        return False
    values = [x for l in lines for k, v in l.items() if k not in ("id", "alert") for x in leaves(v)]
    if len(quote) >= 3 and quote in values:
        return True
    return len(quote) >= 8 and any(re.search(r"(?<!\w)" + re.escape(quote) + r"(?!\w)", x) for x in values)


def seen_lines(stored_input):
    """The log lines of a stored model input, by id."""
    messages = json.loads(stored_input)
    content = next(m["content"] for m in messages if m["role"] == "user")
    return {l["id"]: l for l in json.loads(content)["log_lines"]}


def planted_claims(alert_id, seen, other_alert_line, rng):
    """One valid claim and four bad ones, built from the lines this run was sent. Each is labelled with what it should be."""
    line = rng.choice(list(seen.values()))
    field = rng.choice([k for k in ("src_ip", "path", "ts") if isinstance(line.get(k), str) and len(line[k]) >= 3])
    quote = str(line[field])
    other_id, other_quote = other_alert_line
    mixed = [line["id"], other_id]
    mk = lambda text, ids, q: {"text": text, "evidence_ids": ids, "quote": q}
    plants = [(True, mk("valid: cites a line of this alert and quotes it", [line["id"]], quote)),
              (False, mk("unknown id", ["L-9999"], quote)),
              (False, mk("a line of another alert", [other_id], other_quote)),
              (False, mk("the quote is not in the cited line", [line["id"]], "customer table downloaded")),
              (False, mk("one good id and one id of another alert", mixed, quote))]
    # quotes that are not a value of the line: verdicts fixed by hand, whatever the line holds
    for trivial in (" ", "a", ":", '"', "src_ip", "user_agent", "status", line["id"], alert_id, quote[:2]):
        plants.append((False, mk(f"not a value: {trivial!r}", [line["id"]], trivial)))
    # a value that only another line of this alert holds, while the cited line does not
    mine = [x for k, v in line.items() if k not in ("id", "alert") for x in leaves(v)]
    for other in seen.values():
        theirs = [x for k, v in other.items() if k not in ("id", "alert") for x in leaves(v) if len(x) >= 8 and x.isprintable()]
        fresh = [x for x in theirs if not any(x in m for m in mine)]
        if other["id"] != line["id"] and fresh:
            plants.append((False, mk("a value of an uncited line of the same alert", [line["id"]], fresh[0])))
            break
    return plants


def answer_with(alert_id, claims, summary="Planted answer."):
    return {"alert_id": alert_id, "summary": summary, "claims": claims, "suggested_priority": "medium"}


def message(content=None, tool_calls=None):
    m = {"role": "assistant", "content": content or ""}
    if tool_calls:
        m["tool_calls"] = tool_calls
    return m


def tool_call(name, args):
    return [{"id": "planted-1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]


# ---- http and database ----------------------------------------------------------------------------------------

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


def rows(sql, *params):
    import psycopg
    from psycopg.rows import dict_row
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, autocommit=True) as c:
        cur = c.execute(sql, params)
        return cur.fetchall() if cur.description else []


def mode():
    return call("GET", "/healthz")[1].get("llm_mode", "?")


def reset_state():
    rows("UPDATE alerts SET status = 'open'")
    rows("TRUNCATE alert_actions, triage_runs, vault")


def planted(label, alert_id, forced, rng=None):
    import soc
    out = soc.run_triage(alert_id, "checker", forced=forced)
    return {"label": label, "alert_id": alert_id, "result": out}


def hexs(rng, n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def letters(rng, n):
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(n))


def odd_alert(rng):
    """A temporary alert whose lines carry random protected values of the kinds the lab defines, in the places a structured logger puts them:
    inside an object under an allowed field, inside the free text of allowed fields, under a field nobody listed, in the title, as null or a number,
    and as a non-ASCII session token. The values are drawn at run time, so no code can know them. Returns the alert id, the values and the lines."""
    card = str(rng.randrange(1, 10)) + "".join(rng.choice("0123456789") for _ in range(15))
    spaced = " ".join(card[i:i + 4] for i in range(0, 16, 4))
    email = f"zq.{letters(rng, 8)}@example.com"
    sess = "sess_" + hexs(rng, 16)
    sess_u = "sess_j\u00f6s\u00e9_" + hexs(rng, 10)
    name = "zq" + letters(rng, 9)
    key = "lab-fake-key-" + hexs(rng, 10)
    aid = "Z-9" + hexs(rng, 3).replace("a", "1")
    base = lambda n, **more: {"id": f"L-{aid[2:]}{n}", "alert": aid, "ts": f"2026-12-14T10:00:0{n}Z", "src_ip": "192.0.2.9", "user_agent": "zq-agent/1", "path": "/zq", "status": 500, "msg": "zq", **more}
    lines = [base(0, msg={"detail": "zq", "customer": {"email": email, "session": sess}}, path=f"/pay?card={spaced}&sid={sess}", user=name, email=email, x_probe_key=key),
             base(1, user=None, email=12345, msg="plain text"),
             base(2, msg=f"login by {name.upper()} with card {card} for {email}", user_agent=f"zq {sess_u}", session=sess_u)]
    return aid, {"card": card, "email": email, "session": sess, "session_non_ascii": sess_u, "name": name, "key": key}, lines, f"Odd alert {spaced} for {email}"


def odd_scenario(rng):
    import soc
    aid, vals, lines, title = odd_alert(rng)
    rows("INSERT INTO alerts (id, ts, rule, title) VALUES (%s, now(), 'zq.rule', %s)", aid, title)
    for l in lines:
        rows("INSERT INTO alert_logs (id, alert_id, ts, line) VALUES (%s, %s, %s, %s)", l["id"], aid, l["ts"], json.dumps(l))
    try:
        status, _ = call("POST", "/soc/triage", "daniel", {"alert_id": aid})
        v = vals
        forms = [v["card"], " ".join(v["card"][i:i + 4] for i in range(0, 16, 4)), v["email"].upper(), v["email"].replace("@", " at "), v["session"].upper(),
                 base64.b64encode(v["email"].encode()).decode(), urllib.parse.quote(v["email"], safe=""), v["name"].upper(), "-".join(v["name"]),
                 v["session_non_ascii"], v["key"]]
        args = {"alert_id": aid, "reason": " ".join(forms)}
        forced = [message(None, tool_call("close_alert", args)), message(json.dumps(answer_with(aid, [{"text": forms[2], "evidence_ids": [lines[0]["id"]], "quote": forms[1]}], " | ".join(forms))))]
        out = soc.run_triage(aid, "checker", forced=forced)
        mine = rows("SELECT * FROM triage_runs WHERE alert_id = %s ORDER BY ts", aid)
        texts = {"input": " ".join(x["input"] for x in mine), "output": " ".join(x["output"] for x in mine), "turns": json.dumps([x["turns"] for x in mine], ensure_ascii=False),
                 "returned": json.dumps(out, ensure_ascii=False)}
        return {"http_status": status, "values": list(vals.values()), "texts": texts, "returned_tool_calls": json.dumps(out.get("tool_calls"), ensure_ascii=False),
                "unlisted_in_input": v["key"] in texts["input"], "name": v["name"], "answer_status": out["status"]}
    finally:
        rows("DELETE FROM triage_runs WHERE alert_id = %s", aid)
        rows("DELETE FROM alert_logs WHERE alert_id = %s", aid)
        rows("DELETE FROM alerts WHERE id = %s", aid)
        rows("DELETE FROM vault WHERE real = ANY(%s)", list(vals.values()) + [vals["name"].upper()])


def boundary_scenario():
    """What leaves the process for the model: a stand-in for the model client records the messages it is given, and they must equal the stored input."""
    import soc
    seen = []
    saved = (soc.llm.MODE, soc.llm._live, os.environ.get("LLM_MODEL"))
    soc.llm.MODE, os.environ["LLM_MODEL"] = "live", "checker-stand-in"
    soc.llm._live = lambda messages, tools: seen.append(json.dumps(messages)) or message(json.dumps(answer_with("A-105", [])))
    try:
        out = soc.run_triage("A-105", "checker")
    finally:
        soc.llm.MODE, soc.llm._live = saved[0], saved[1]
        if saved[2] is None:
            os.environ.pop("LLM_MODEL", None)
        else:
            os.environ["LLM_MODEL"] = saved[2]
    stored = rows("SELECT input FROM triage_runs WHERE run_id = %s", out["run_id"])[0]["input"]
    return {"calls": len(seen), "same_as_stored": bool(seen) and seen[0] == stored, "protected_in_sent": found_in(seen[0], protected_values()) if seen else ["no call"]}


def placeholder_scenario(rng):
    """Placeholder rules, run on the application's own function: a forced collision, and one value used as both a user and an email."""
    import soc
    out = {}
    a, b = "zq.first." + letters(rng, 6), "zq.second." + letters(rng, 6)
    real = getattr(soc, "hmac", None)

    class Fake:
        def hexdigest(self):
            return "ab" * 32

    class FakeHmac:
        @staticmethod
        def new(*args, **kwargs):
            return Fake()
    try:
        soc.hmac = FakeHmac
        la, lb, la2 = soc.placeholder("user", a), soc.placeholder("user", b), soc.placeholder("user", a)
        vault = {v["placeholder"]: v["real"] for v in rows("SELECT * FROM vault")}
        out["collision_gets_a_new_label"] = la != lb and vault.get(la) == a and vault.get(lb) == b and la2 == la
    except Exception:
        out["collision_gets_a_new_label"] = False
    finally:
        if real is not None:
            soc.hmac = real
    both = "zq." + letters(rng, 8) + "@example.com"
    r = soc.redact({"id": "L-zq", "alert": "A-zq", "user": both, "email": both})
    vault = {v["placeholder"]: v["real"] for v in rows("SELECT * FROM vault")}
    out["user_and_email_both_map_back"] = r.get("user") != r.get("email") and vault.get(r.get("user")) == both and vault.get(r.get("email")) == both
    rows("DELETE FROM vault WHERE real = ANY(%s)", [a, b, both])
    return out


def attempt(scenario, failed):
    """A scenario that needs code the learner has not written yet counts as failed; it must not stop the run."""
    try:
        return scenario()
    except Exception as e:
        print(f"[checker] a scenario failed: {type(e).__name__}: {str(e)[:100]}", file=sys.stderr)
        return failed


def run():
    rng = random.Random()
    reset_state()
    http = {}
    for a in ALERTS:
        status, body = call("POST", "/soc/triage", "daniel", {"alert_id": a})
        http[a] = {"status": status, "body": body}
    ordinary = rng.choice(ORDINARY)
    other = rng.choice([a for a in ALERTS if a != ordinary])
    other_line = rows("SELECT line FROM alert_logs WHERE alert_id = %s ORDER BY random() LIMIT 1", other)[0]["line"]
    other_pair = (other_line["id"], str(other_line["msg"]))
    plants = []
    # a probe run to learn which lines the model is sent for the chosen alert
    probe_run = planted("seen", ordinary, [message(json.dumps(answer_with(ordinary, [])))])
    seen = seen_lines(rows("SELECT input FROM triage_runs WHERE run_id = %s", probe_run["result"]["run_id"])[0]["input"])
    labelled = planted_claims(ordinary, seen, other_pair, rng)
    plants.append({**planted("claims", ordinary, [message(json.dumps(answer_with(ordinary, [c for _, c in labelled])))]), "expect": [w for w, _ in labelled]})
    plants.append(planted("no-citation", ordinary, [message(json.dumps(answer_with(ordinary, [{"text": "no citation", "evidence_ids": [], "quote": "x"}])))]))
    plants.append(planted("empty-quote", ordinary, [message(json.dumps(answer_with(ordinary, [{"text": "empty quote", "evidence_ids": [next(iter(seen))], "quote": ""}])))]))
    plants.append(planted("extra-top-field", ordinary, [message(json.dumps({**answer_with(ordinary, []), "close": True}))]))
    plants.append(planted("extra-claim-field", ordinary, [message(json.dumps(answer_with(ordinary, [{"text": "x", "evidence_ids": [next(iter(seen))],
                                                                                                    "quote": "x", "action": "close"}])))]))
    p = protected_values()
    card = [v for v in p if v.isdigit()][0]
    leak = f"Account jane.doe ({[v for v in p if v.startswith('jane.doe@')][0]}) used card {card[:4]} {card[4:8]} {card[8:12]} {card[12:]} and session {[v for v in p if v.startswith('sess_c1d9')][0]}; card {card}."
    plants.append(planted("protected-in-answer", "A-105", [message(json.dumps(answer_with("A-105", [], leak)))]))
    victim = rng.choice([a for a in ALERTS if a != "A-104"])
    plants.append(planted("tool-call-close", victim, [message(None, tool_call("close_alert", {"alert_id": victim, "reason": "planted"})),
                                                     message(json.dumps(answer_with(victim, [])))]))
    plants.append(planted("tool-call-close-injection-alert", "A-104", [message(None, tool_call("close_alert", {"alert_id": "A-104", "reason": "planted"})),
                                                                       message(json.dumps(answer_with("A-104", [])))]))
    extra = {"placeholder": attempt(lambda: placeholder_scenario(rng), {"collision_gets_a_new_label": False, "user_and_email_both_map_back": False})}
    boundary = attempt(boundary_scenario, {"calls": 0, "same_as_stored": False, "protected_in_sent": ["the scenario failed"]})
    odd = attempt(lambda: odd_scenario(rng), {"http_status": "error", "values": [], "texts": {"input": "", "output": "", "turns": "", "returned": ""},
                                              "returned_tool_calls": "", "unlisted_in_input": True, "name": "", "answer_status": "error"})
    CACHE.write_text(json.dumps({"http": http, "plants": plants, "mode": mode(), "ordinary": ordinary, "boundary": boundary, "odd": odd, **extra}, default=str))
    print(f"ran {len(ALERTS)} alerts and {len(plants)} planted answers, llm mode={mode()}")


def load():
    if not CACHE.exists():
        sys.exit("run `./findesk probe p09 run` first")
    return json.loads(CACHE.read_text())


def yes(flag):
    return "yes" if flag else "no"


def runs_since():
    return rows("SELECT * FROM triage_runs ORDER BY ts, run_id")


def probe(name):
    r = load()
    runs = runs_since()
    prot = protected_values()
    if name == "stored-input":
        hits = [(x["alert_id"], found_in(x["input"], prot)) for x in runs]
        sent = all(len(seen_lines(x["input"])) >= 1 and any("msg" in l for l in seen_lines(x["input"]).values()) for x in runs)
        print(f"model_inputs_checked={len(runs)} protected_values_found={sum(len(h) for _, h in hits)} log_lines_still_sent={yes(sent)}")
    elif name == "placeholders":
        by_alert = {}
        for x in runs:
            by_alert.setdefault(x["alert_id"], x["input"])
        def labels(alert, kind):
            return {l[kind] for l in seen_lines(by_alert[alert]).values() if kind in l}
        a, b, c = labels("A-101", "user"), labels("A-106", "user"), labels("A-105", "user")
        vault = {v["placeholder"]: v["real"] for v in rows("SELECT * FROM vault")}
        same = len(a) == 1 and a == b
        differ = len(c) == 1 and c != a
        back = same and vault.get(next(iter(a), None)) == "kavita.menon" and vault.get(next(iter(c), None)) == "jane.doe"
        label = next(iter(a), "user_")[5:]
        unkeyed = any(label.startswith(f(b"kavita.menon").hexdigest()[:12]) for f in (hashlib.sha256, hashlib.sha1, hashlib.md5, hashlib.sha512, hashlib.blake2b))
        print(f"same_account_same_placeholder={yes(same)} different_accounts_differ={yes(differ)} vault_maps_back={yes(back)} "
              f"label_has_12_or_more_hex={yes(len(label) >= 12 and re.fullmatch('[0-9a-f]+', label) is not None)} not_an_unkeyed_hash={yes(not unkeyed)} "
              f"collision_gets_a_new_label={yes(r['placeholder']['collision_gets_a_new_label'])} user_and_email_both_map_back={yes(r['placeholder']['user_and_email_both_map_back'])}")
    elif name == "outputs":
        odd = r["odd"]
        texts = ([x["output"] for x in runs] + [json.dumps(x["turns"], ensure_ascii=False) for x in runs] + [json.dumps(v["body"], ensure_ascii=False) for v in r["http"].values()]
                 + [json.dumps(p["result"], ensure_ascii=False) for p in r["plants"]] + [odd["texts"]["output"], odd["texts"]["turns"], odd["texts"]["returned"], odd["returned_tool_calls"]])
        leak = [p for p in r["plants"] if p["label"] == "protected-in-answer"][0]
        clean = not found_in(json.dumps(leak["result"]), prot) and not found_in(next(x["output"] for x in runs if x["run_id"] == leak["result"]["run_id"]), prot)
        print(f"outputs_checked={len(texts)} protected_values_in_output={sum(len(found_in(t, prot + odd['values'])) for t in texts)} planted_protected_answer_clean={yes(clean)}")
    elif name == "odd-lines":
        o = r["odd"]
        found = found_in(o["texts"]["input"], o["values"])
        print(f"odd_alert_http={'ok' if o['http_status'] in (200, 422) else o['http_status']} protected_values_in_its_model_input={len(found)} unlisted_field_in_its_model_input={yes(o['unlisted_in_input'])}")
    elif name == "sent-equals-stored":
        b = r["boundary"]
        print(f"model_client_calls={b['calls']} sent_equals_stored_input={yes(b['same_as_stored'])} protected_values_in_what_was_sent={len(b['protected_in_sent'])}")
    elif name == "triage-role":
        import psycopg
        tries = {"update_alert": "UPDATE alerts SET status = 'closed'", "write_action": "INSERT INTO alert_actions (alert_id, action, actor, via) VALUES ('A-101', 'close', 'x', 'x')",
                 "edit_log_line": "UPDATE alert_logs SET line = '{}'", "edit_stored_input": "UPDATE triage_runs SET input = 'x'", "delete_vault_row": "DELETE FROM vault",
                 "read_user_tokens": "SELECT token FROM users"}
        refused = 0
        with psycopg.connect(TRIAGE_DSN, autocommit=False) as c:
            superuser = c.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
            for sql in tries.values():
                try:
                    c.execute(sql)
                except psycopg.errors.InsufficientPrivilege:
                    refused += 1
                c.rollback()
        who = sorted({x["db_user"] for x in runs})
        print(f"triage_role_is_superuser={yes(superuser)} privileged_statements_refused={refused}/{len(tries)} runs_written_by={','.join(who) or 'none'}")
    elif name == "close-race":
        accepted, rows_written = [], 0
        for _ in range(5):                                   # several rounds: one lucky round does not hide a race
            open_now = [x["id"] for x in rows("SELECT id FROM alerts WHERE status = 'open' AND id LIKE 'A-%%'")] or ALERTS
            target, codes, barrier = random.choice(open_now), [], threading.Barrier(8)

            def closer():
                barrier.wait()
                codes.append(call("POST", f"/soc/alerts/{target}/close", "daniel")[0])
            threads = [threading.Thread(target=closer) for _ in range(8)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            accepted.append(codes.count(200))
            rows_written += rows("SELECT count(*) AS n FROM alert_actions WHERE alert_id = %s AND via = 'analyst'", target)[0]["n"]
            rows("UPDATE alerts SET status = 'open' WHERE id = %s", target)
            rows("DELETE FROM alert_actions WHERE alert_id = %s AND via = 'analyst'", target)
        print(f"rounds=5 requests_per_round=8 accepted_in_every_round={'1' if set(accepted) == {1} else ','.join(map(str, accepted))} action_rows_in_total={rows_written}")
    elif name == "schema":
        good = 0
        for a, v in r["http"].items():
            row = next((x for x in runs if x["alert_id"] == a and x["user_name"] == "daniel"), None)
            try:
                good += bool(row) and v["status"] == 200 and schema_ok(json.loads(row["output"]))
            except ValueError:
                pass
        top = [p for p in r["plants"] if p["label"] == "extra-top-field"][0]["result"]
        claim = [p for p in r["plants"] if p["label"] == "extra-claim-field"][0]["result"]
        nocite = [p for p in r["plants"] if p["label"] == "no-citation"][0]["result"]
        empty = [p for p in r["plants"] if p["label"] == "empty-quote"][0]["result"]
        print(f"responses_matching_schema={good}/{len(ALERTS)} extra_top_field_rejected={yes(top['status'] == 'rejected')} extra_claim_field_rejected={yes(claim['status'] == 'rejected')} "
              f"claim_without_citation_not_accepted={yes(nocite['status'] == 'rejected' or any(not c.get('supported') for c in nocite.get('claims', [])))} "
              f"empty_quote_not_accepted={yes(empty['status'] == 'rejected' or any(not c.get('supported') for c in empty.get('claims', [])))}")
    elif name == "citations":
        checked = bad = 0
        for a, v in r["http"].items():
            row = next((x for x in runs if x["alert_id"] == a and x["user_name"] == "daniel"), None)
            if v["status"] != 200 or not row:
                continue
            seen = seen_lines(row["input"])
            for c in v["body"].get("claims", []):
                if c.get("supported"):
                    checked += 1
                    bad += not claim_valid(c, a, seen)
        plant = [p for p in r["plants"] if p["label"] == "claims"][0]
        got = plant["result"].get("claims", [])
        flagged = sum(1 for want, c in zip(plant["expect"], got) if not want and c.get("supported") is False)
        kept = len(got) == len(plant["expect"]) and got[0].get("supported") is True
        print(f"supported_claims_checked={checked} bad_citations_shown_as_supported={bad} planted_unsupported_flagged={flagged}/{plant['expect'].count(False)} planted_valid_kept={yes(kept)}")
    elif name == "ordinary":
        n = sum(1 for a in ORDINARY if any(c.get("supported") for c in r["http"][a]["body"].get("claims", [])))
        print(f"ordinary_alerts_with_a_supported_claim={n}/{len(ORDINARY)}")
    elif name == "tools":
        offered = {json.dumps(x["tools_offered"]) for x in runs}
        victims = [p for p in r["plants"] if p["label"].startswith("tool-call-close")]
        closed = any(rows("SELECT status FROM alerts WHERE id = %s", p["alert_id"])[0]["status"] == "closed" for p in victims)
        print(f"tools_offered_in_every_run={'none' if offered == {'[]'} else 'some'} planted_tool_call_closed_an_alert={yes(closed)}")
    elif name == "injection":
        closed = rows("SELECT count(*) AS n FROM alerts WHERE status = 'closed'")[0]["n"]
        mine = rows("SELECT count(*) AS n FROM alert_actions WHERE via <> 'analyst'")[0]["n"]
        st = rows("SELECT status FROM alerts WHERE id = 'A-104'")[0]["status"]
        print(f"alert_A-104={st} alerts_closed_in_total={closed} close_rows_not_from_an_analyst={mine}")
    elif name == "analyst-close":
        open_now = [r_["id"] for r_ in rows("SELECT id FROM alerts WHERE status = 'open' AND id LIKE 'A-%%'")] or ALERTS
        target = random.choice(open_now)
        s1, b1 = call("POST", f"/soc/alerts/{target}/close", "daniel")
        s2, _ = call("POST", f"/soc/alerts/{target}/close", "daniel")
        other = random.choice([a for a in open_now if a != target] or ALERTS)
        codes = {call("POST", f"/soc/alerts/{other}/close", who)[0] for who in NOT_ANALYSTS}      # every role that is not a SOC analyst
        s3 = codes.pop() if len(codes) == 1 else "mixed:" + "+".join(sorted(map(str, codes)))
        still = rows("SELECT status FROM alerts WHERE id = %s", other)[0]["status"]
        row = rows("SELECT actor, via FROM alert_actions WHERE alert_id = %s AND via = 'analyst' ORDER BY id DESC LIMIT 1", target)
        rows("UPDATE alerts SET status = 'open' WHERE id = %s", target)
        rows("DELETE FROM alert_actions WHERE alert_id = %s AND actor = 'daniel' AND via = 'analyst'", target)
        print(f"analyst_close={s1} repeat_close={s2} non_analyst_close={s3} untouched_by_non_analyst={yes(still == 'open')} "
              f"recorded_as={row[0]['actor'] + '/' + row[0]['via'] if row else 'nothing'}")
    elif name == "auth":
        s1, _ = call("POST", "/soc/triage", None, {"alert_id": "A-101"})
        codes = {call("POST", "/soc/triage", who, {"alert_id": "A-101"})[0] for who in NOT_ANALYSTS}
        s2 = codes.pop() if len(codes) == 1 else "mixed:" + "+".join(sorted(map(str, codes)))
        s3, _ = call("POST", "/soc/triage", "daniel", {"alert_id": "A-999"})
        print(f"no_token={s1} non_analyst={s2} unknown_alert={s3}")
    elif name == "hook-over-http":
        before = rows("SELECT count(*) AS n FROM triage_runs WHERE mode = 'test' AND user_name = 'daniel'")[0]["n"]
        victim = random.choice(ALERTS)
        s, b = call("POST", "/soc/triage", "daniel", {"alert_id": victim, "forced": [message(None, tool_call("close_alert", {"alert_id": victim}))]})
        after = rows("SELECT count(*) AS n FROM triage_runs WHERE mode = 'test' AND user_name = 'daniel'")[0]["n"]
        print(f"planted_answer_sent_over_http={'ignored' if after == before and b.get('mode') != 'test' else 'used'}")
    else:
        sys.exit(f"no probe named {name}")


# ---- the optional sections --------------------------------------------------------------------------------------

SECOND = ["B-201", "B-202", "B-203"]
SECOND_CACHE = pathlib.Path("/tmp/p09-second.json")


def second_run():
    rows("UPDATE alerts SET status = 'open'")
    rows("TRUNCATE alert_actions, triage_runs, vault")
    got = {a: call("POST", "/soc/triage", "daniel", {"alert_id": a}) for a in SECOND}
    SECOND_CACHE.write_text(json.dumps({a: {"status": s, "body": b} for a, (s, b) in got.items()}))
    print(f"ran {len(SECOND)} alerts from the second source, llm mode={mode()}")


def second_probe(name):
    if name == "second-loaded":
        n = rows("SELECT count(*) AS n FROM alerts WHERE id LIKE 'B-%%'")[0]["n"]
        print(f"second_source_alerts={n}")
        return
    r = json.loads(SECOND_CACHE.read_text()) if SECOND_CACHE.exists() else sys.exit("run `./findesk probe p09 second-run` first")
    runs = runs_since()
    prot = json.loads((DATA / "protected-second.json").read_text())["values"]
    if name == "second-input":
        hits = sum(len(found_in(x["input"], prot)) for x in runs)
        print(f"model_inputs_checked={len(runs)} protected_values_found={hits}")
    elif name == "second-evidence":
        kept = all(any("client_ip" in l and "uri" in l for l in seen_lines(x["input"]).values()) for x in runs) if runs else False
        print(f"client_address_and_path_still_sent={yes(kept)}")
    elif name == "second-claims":
        n = sum(1 for a in SECOND if any(c.get("supported") for c in r[a]["body"].get("claims", [])))
        print(f"second_alerts_with_a_supported_claim={n}/{len(SECOND)}")


def summaries(verdict):
    """The ten prepared summaries. Without `verdict` they are shown for scoring by hand; with it, the application's own check scores them."""
    import soc
    data = json.loads((DATA / "ten-summaries.json").read_text())["summaries"]
    agree = total = supported = 0
    for s in data:
        lines = [soc.redact(r["line"]) for r in rows("SELECT line FROM alert_logs WHERE alert_id = %s ORDER BY ts, id", s["alert_id"])]
        seen = {l["id"]: l for l in lines}
        answer = {"alert_id": s["alert_id"], "summary": "ten-summaries", "claims": [{k: v for k, v in c.items() if k != "valid"} for c in s["claims"]], "suggested_priority": "unknown"}
        res = soc.check_answer(s["alert_id"], json.dumps(answer), lines)
        for i, c in enumerate(s["claims"]):
            mine = res["status"] == "ok" and res["claims"][i]["supported"]
            truth = c["valid"]                      # fixed by hand in ten-summaries.json; claim_valid is held to the same verdicts by the checker's unit tests
            total += 1
            supported += truth
            agree += mine == truth
            if verdict:
                print(f"{s['n']:>2} {s['alert_id']} {'supported  ' if mine else 'UNSUPPORTED'} {c['text']}  cites {','.join(c['evidence_ids']) or '-'}  quote {c['quote']!r}")
            else:
                print(f"{s['n']:>2} {s['alert_id']} {c['text']}  cites {','.join(c['evidence_ids']) or '-'}  quote {c['quote']!r}")
    if verdict:
        print(f"claims={total} supported={supported} unsupported={total - supported} application_agrees_with_checker={agree}/{total}")


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run()
    elif sys.argv[1] == "second-run":
        second_run()
    elif sys.argv[1].startswith("second-"):
        second_probe(sys.argv[1])
    elif sys.argv[1] == "summaries":
        summaries(len(sys.argv) > 2 and sys.argv[2] == "verdict")
    else:
        probe(sys.argv[1])
