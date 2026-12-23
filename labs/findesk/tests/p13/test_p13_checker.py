"""The Project 13 checker's own logic: the lesson's table, the random variants, the key scan, the fill plan and the key hash."""
import hashlib
import json
import pathlib
import random
import sys

sys.path.insert(0, "/checks")
import p13 as chk

LOG = pathlib.Path("/data/p13/usage-log.json")


def test_the_shipped_log_gives_the_lesson_table():
    got = chk.simulate(json.loads(LOG.read_text()))
    assert chk.table_line(got) == "search=20/0/0/18000 summarizer=9/3/8/30000 reports=8/0/0/12000"


def test_the_shipped_log_has_the_48_calls_of_the_lesson():
    log = json.loads(LOG.read_text())
    assert len(log) == 48
    by = {s: [c for c in log if c["service"] == s] for s in ("search", "summarizer", "reports")}
    assert [len(by[s]) for s in by] == [20, 20, 8]
    assert [c["tokens"] for c in by["summarizer"][:5]] == [1200] * 5 and all(c["model"] == "small" for c in by["summarizer"][:5])
    assert [c["model"] for c in by["summarizer"][5:8]] == ["large"] * 3
    assert [c["tokens"] for c in by["summarizer"][8:]] == [6000] * 12


def test_a_call_that_starts_with_room_left_is_admitted_even_when_it_is_larger_than_the_room():
    log = [{"service": "reports", "model": "small", "tokens": 12000}, {"service": "reports", "model": "small", "tokens": 12000},
           {"service": "reports", "model": "small", "tokens": 8000}]
    got = chk.simulate(log)["reports"]
    assert (got["200"], got["429"], got["tokens"]) == (2, 1, 24000)            # the second call took the service past 20000; the third found no room


def test_a_key_at_its_ceiling_gets_429_for_any_model_and_a_model_outside_the_list_gets_403_before_that():
    log = [{"service": "reports", "model": "small", "tokens": 20000}, {"service": "reports", "model": "xl", "tokens": 5},
           {"service": "search", "model": "large", "tokens": 900}]
    got = chk.simulate(log)
    assert got["reports"]["429"] == 1 and got["reports"]["403"] == 0
    assert got["search"]["403"] == 1 and got["search"]["tokens"] == 0


def test_random_variants_differ_by_seed_and_repeat_for_the_same_seed():
    assert chk.make_log(1) == chk.make_log(1) and chk.make_log(1) != chk.make_log(2)
    for seed in range(20):
        got = chk.simulate(chk.make_log(seed))
        assert sum(r["200"] + r["403"] + r["429"] for r in got.values()) == len(chk.make_log(seed))


def test_random_variants_reach_a_ceiling_and_try_a_forbidden_model_often_enough_to_catch_a_special_case():
    hits = [chk.simulate(chk.make_log(s)) for s in range(20)]
    assert sum(1 for h in hits if any(r["429"] for r in h.values())) >= 10
    assert sum(1 for h in hits if any(r["403"] for r in h.values())) >= 10


def test_the_key_scan_finds_the_provider_key_and_the_master_key_and_nothing_else():
    key, master = "sk-lab-fake-" + "0123456789abcdef01234567", "sk-lab-master-" + "0123456789abcdef01234567"
    assert chk.key_hits(f"x {key} y {master}") == [key, master]
    assert chk.key_hits("sk-0123456789abcdef01234567890123456789") == []          # a virtual key looks like this and is not a lab secret


def test_the_spend_may_never_pass_the_ceiling():
    assert chk.overshoot(final=20000, ceiling=20000) == 0 and chk.overshoot(final=19000, ceiling=20000) == 0
    assert chk.overshoot(final=20001, ceiling=20000) == 1


def test_a_fill_plan_adds_up_to_exactly_the_ceiling():
    for seed in range(50):
        sizes = chk.fill_plan(30_000, random.Random(seed))
        assert sum(sizes) == 30_000 and all(0 < s <= 4000 for s in sizes)


def test_the_gateway_names_a_key_by_its_sha256():
    assert chk.token_hash("sk-abc") == hashlib.sha256(b"sk-abc").hexdigest()


def test_the_soft_budget_is_80_percent_of_each_ceiling():
    assert chk.SOFT == {"search": 40_000, "summarizer": 24_000, "reports": 16_000}


def log_of(*calls):
    return [{"service": s, "model": m, "tokens": t} for s, m, t in calls]


def rule_statuses(log):
    """The statuses the rule gives, calling the gateway's rule directly."""
    used, out = {"search": 0, "summarizer": 0, "reports": 0}, []
    for c in log:
        if used[c["service"]] >= chk.CEILING[c["service"]]:
            out.append(429)
        elif c["model"] not in chk.ALLOWED[c["service"]]:
            out.append(403)
        else:
            used[c["service"]] += c["tokens"]
            out.append(200)
    return out


def test_judge_accepts_the_rule_for_the_shipped_log_and_for_random_logs():
    log = json.loads(LOG.read_text())
    ok, seen = chk.judge(log, rule_statuses(log))
    assert ok and seen["summarizer"] == {"200": 9, "403": 3, "429": 8, "tokens": 30000}
    for seed in range(30):
        log = chk.make_log(seed)
        assert chk.judge(log, rule_statuses(log))[0]


def test_judge_has_no_exception_for_the_call_straight_after_the_one_that_crossed_the_ceiling():
    log = log_of(("reports", "small", 20000), ("reports", "small", 5), ("reports", "small", 5))
    assert chk.judge(log, [200, 429, 429])[0] is True
    assert chk.judge(log, [200, 200, 429])[0] is False                # admitted although the spend was at the ceiling
    assert chk.judge(log, [200, 429, 200])[0] is False


def test_judge_wants_429_at_the_ceiling_for_every_model_and_403_below_it_for_a_model_outside_the_list():
    log = log_of(("reports", "small", 20000), ("reports", "xl", 5))
    assert chk.judge(log, [200, 429])[0] is True and chk.judge(log, [200, 403])[0] is False
    log = log_of(("search", "large", 100), ("search", "small", 100))
    assert chk.judge(log, [403, 200])[0] is True
    assert chk.judge(log, [200, 200])[0] is False and chk.judge(log, [403, 403])[0] is False


def test_judge_fails_when_a_status_is_missing():
    assert chk.judge(log_of(("search", "small", 5)), [])[0] is False


def test_the_replay_reports_a_call_admitted_after_the_recorded_spend_reached_the_ceiling(monkeypatch):
    import usage_replay as ur
    calls = iter([(200, {"usage": {"total_tokens": 20000}}), (200, {"usage": {"total_tokens": 5}}), (429, {})])
    monkeypatch.setattr(ur, "post", lambda *a, **k: next(calls))
    monkeypatch.setattr(ur, "ceilings", lambda: {"reports": 20000.0})
    monkeypatch.setattr(ur, "service_keys_in_use", lambda: {"search": "k1", "summarizer": "k2", "reports": "k3"})
    monkeypatch.setattr(ur, "recorded_spend", lambda key: 20000.0)
    monkeypatch.setattr(ur, "ask_budget", lambda key: 429)
    out = ur.replay(log_of(("reports", "small", 20000), ("reports", "small", 5), ("reports", "small", 5)))
    assert out["_calls"] == [200, 200, 429] and len(out["_over"]) == 1 and out["_over"][0]["call"] == 1 and out["_timeouts"] == []


def test_the_replay_fails_loudly_when_the_recorded_spend_never_arrives(monkeypatch):
    import usage_replay as ur
    monkeypatch.setattr(ur, "post", lambda *a, **k: (200, {"usage": {"total_tokens": 20000}}))
    monkeypatch.setattr(ur, "ceilings", lambda: {"reports": 20000.0})
    monkeypatch.setattr(ur, "service_keys_in_use", lambda: {"search": "k1", "summarizer": "k2", "reports": "k3"})
    monkeypatch.setattr(ur, "recorded_spend", lambda key: 0.0)
    monkeypatch.setattr(ur, "wait_for_recorded_spend", lambda key, at_least, seconds=30: (0.0, 30.0, False))
    monkeypatch.setattr(ur, "wait_until_refused", lambda key, seconds=30: (30.0, False))
    out = ur.replay(log_of(("reports", "small", 20000)))
    assert out["_timeouts"] and out["_timeouts"][0]["service"] == "reports"


def test_a_call_counts_for_a_spend_log_row_only_when_the_gateway_writes_one(monkeypatch):
    import usage_replay as ur
    gw, svc = ur.GATEWAY + "/v1/chat/completions", ur.BASE + "/svc/search/complete"
    assert all(ur.counts_a_row(gw, {"model": "small"}, st) for st in (200, 403, 429))
    monkeypatch.setattr(ur, "service_uses_gateway", lambda service: service == "search")                 # services.json: search points at the gateway, the others at the provider
    assert ur.counts_a_row(svc, {"model": "small", "tokens": 5}, 200)
    assert not ur.counts_a_row(ur.BASE + "/svc/reports/complete", {"model": "small", "tokens": 5}, 200)
    assert not ur.counts_a_row(gw, {"model": "small"}, 401)                       # refused before the gateway knows the key: no row
    assert not ur.counts_a_row(gw, {"model": ur.ORACLE_MODEL}, 429)               # the free "is the key at its ceiling" call is left out of the counts
    assert not ur.counts_a_row(ur.PROVIDER + "/v1/chat/completions", {"model": "small"}, 200)
    assert not ur.counts_a_row(ur.GATEWAY + "/key/generate", {"key_alias": "x"}, 200)


def test_the_wait_for_the_gateways_spend_returns_when_it_has_landed_and_fails_loudly_when_it_never_does(monkeypatch):
    import usage_replay as ur
    states = iter([(False, 0, 2, 0), (False, 1, 2, 0), (True, 2, 2, 0)])
    monkeypatch.setattr(ur, "spend_landed", lambda: next(states))
    monkeypatch.setattr(ur, "write_barrier", lambda seconds=30: 0.0)
    monkeypatch.setattr(ur.time, "sleep", lambda s: None)
    assert ur.wait_settled() >= 0
    monkeypatch.setattr(ur, "spend_landed", lambda: (False, 1, 2, 1))
    import pytest
    with pytest.raises(TimeoutError, match="1 spend-log rows for 2 calls sent, 1 keys behind"):
        ur.wait_settled(seconds=0)


def test_a_counted_call_is_remembered_until_the_day_is_cleared(monkeypatch):
    import usage_replay as ur
    ur._SENT["rows"] = 0
    monkeypatch.setattr(ur, "_send", lambda *a, **k: (200, {}))
    ur.request("POST", ur.GATEWAY + "/v1/chat/completions", {"model": "small"})
    ur.request("POST", ur.GATEWAY + "/v1/chat/completions", {"model": ur.ORACLE_MODEL})
    assert ur._SENT["rows"] == 1
    ur._SENT["rows"] = 0


def test_a_probe_that_sends_calls_leaves_the_gateways_spend_written_before_it_ends():
    """The next probe is a new process that cannot know what the last one sent: a call whose spend is still unwritten when the next probe clears the day lands in
    the next probe's log (a probe that read 0 refused calls in one run because of it). So a probe that calls the gateway ends with clear_state or run_log's wait."""
    import inspect
    for name, probe in chk.PROBES.items():
        lines = [ln.strip() for ln in inspect.getsource(probe).splitlines() if ln.strip() and not ln.strip().startswith(("#", '"""', "print"))]
        body = "\n".join(lines)
        if ("chat(" in body or "ur.post(" in body or "ur.replay(" in body or "run_log(" in body) and name not in ("isolation", "key-forms"):
            tail = "\n".join(lines[-4:])
            assert "clear_state" in tail or "run_log(" in body or "wait_settled" in tail, f"probe {name} ends with calls still unwritten"


def test_the_replay_command_waits_until_the_gateways_spend_has_stopped_changing(monkeypatch):
    """The command you run by hand cannot know what you sent a moment before: it waits until rows and spend have not changed for a whole batch interval, instead of
    sleeping a fixed time, and says so when they never stop."""
    import usage_replay as ur
    import pytest
    clock = {"t": 0.0}
    monkeypatch.setattr(ur.time, "time", lambda: clock["t"])
    monkeypatch.setattr(ur.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    states = iter([(1, 5.0), (2, 9.0)] + [(3, 12.0)] * 100)
    monkeypatch.setattr(ur, "spend_state", lambda: next(states))
    waited = ur.quiesce()
    assert 2.5 <= waited < 6                                   # two changes, then 2.5 s without one
    counter = iter(range(10**6))
    monkeypatch.setattr(ur, "spend_state", lambda: (next(counter), 0.0))
    with pytest.raises(TimeoutError, match="kept changing"):
        ur.quiesce(seconds=5)


class _Gateway:
    """A gateway that writes what was queued for it only when a flush happens (every 2 seconds in the real one), in order. The learner's last call is queued and
    unwritten when the checker starts."""

    def __init__(self):
        self.rows, self.queue, self.polls, self.deleted = [], [("search", 100)], 0, []

    def flush(self):
        self.rows += self.queue
        self.queue = []

    def owner(self):
        gw = self

        class Conn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                class Result:
                    def __init__(self, row):
                        self.row = row

                    def fetchone(self):
                        return self.row

                if "TRUNCATE" in sql:
                    gw.rows = []
                    return Result(None)
                alias = params[0]
                gw.polls += 1
                if gw.polls == 3:
                    gw.flush()                                  # the gateway's own timer: the queue is written between two polls
                mine = [r for r in gw.rows if r[0] == alias]
                return Result((len(mine), sum(r[1] for r in mine)))
        return Conn()


def _fake_gateway(monkeypatch):
    import usage_replay as ur
    gw = _Gateway()
    monkeypatch.setattr(ur, "_BARRIER", {"passed": False})
    monkeypatch.setattr(ur, "owner", gw.owner)
    monkeypatch.setattr(ur.time, "sleep", lambda s: None)

    def api(method, path, body=None):
        if path == "/key/generate":
            gw.alias = body["key_alias"]
            return 200, {"key": "sk-barrier"}
        gw.deleted += body["key_aliases"]
        return 200, {}
    monkeypatch.setattr(ur, "api", api)
    monkeypatch.setattr(ur, "post", lambda url, body, headers=None: (gw.queue.append((gw.alias, 1)), (200, {}))[1])
    return gw, ur


def test_the_checker_waits_for_the_gateway_to_write_what_was_queued_before_it_started_and_then_clears_the_day(monkeypatch):
    """Found on the learner path: the checker started a second after the learner's last call, cleared the day, and the gateway then wrote that call into the new day
    (two extra rows in the replay, 50 for 48 calls). The clear must come after the gateway has written everything queued before the checker began."""
    gw, ur = _fake_gateway(monkeypatch)
    monkeypatch.setattr(ur, "spend_landed", lambda: (True, 0, 0, 0))
    monkeypatch.setattr(ur, "service_keys", lambda: {})
    monkeypatch.setattr(ur, "provider_admin", lambda *a, **k: (200, {}))
    monkeypatch.setattr(ur, "post", lambda url, body, headers=None: (gw.queue.append((gw.alias, 1)), (200, {}))[1] if "chat" in url else (200, {}))
    ur.clear_state()
    gw.flush()                                                  # whatever the gateway still had to write lands now
    assert gw.rows == [], f"rows from before the checker started landed in its day: {gw.rows}"
    assert gw.deleted == [gw.alias]                             # the barrier key does not stay behind


def test_the_barrier_runs_once_and_fails_loudly_when_the_gateway_never_writes(monkeypatch):
    import pytest
    gw, ur = _fake_gateway(monkeypatch)
    assert ur.write_barrier() >= 0
    polls = gw.polls
    assert ur.write_barrier() == 0.0 and gw.polls == polls      # a second call in the same process waits for nothing
    gw2, ur = _fake_gateway(monkeypatch)
    gw2.flush = lambda: None                                    # the gateway never writes
    clock = {"t": 0.0}
    monkeypatch.setattr(ur.time, "time", lambda: clock["t"])
    monkeypatch.setattr(ur.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + 5))
    with pytest.raises(TimeoutError, match="had not written the spend of a call of its own"):
        ur.write_barrier(seconds=10)
    assert gw2.deleted == [gw2.alias]
