"""The Project 13 checker's own logic: the lesson's table, the random variants, the key scan and the overshoot rule."""
import json
import pathlib
import sys

sys.path.insert(0, "/checks")
import p13 as chk

LOG = pathlib.Path("/data/p13/usage-log.json")


def test_the_shipped_log_gives_the_lesson_table():
    got = chk.simulate(json.loads(LOG.read_text()))
    assert chk.table_line(got) == "search=20/0/0/18000/no summarizer=9/3/8/30000/yes reports=8/0/0/12000/no"


def test_the_shipped_log_has_the_48_calls_of_the_lesson():
    log = json.loads(LOG.read_text())
    assert len(log) == 48
    by = {s: [c for c in log if c["service"] == s] for s in ("search", "summarizer", "reports")}
    assert [len(by[s]) for s in by] == [20, 20, 8]
    assert [c["tokens"] for c in by["summarizer"][:5]] == [1200] * 5 and all(c["model"] == "small" for c in by["summarizer"][:5])
    assert [c["model"] for c in by["summarizer"][5:8]] == ["large"] * 3
    assert [c["tokens"] for c in by["summarizer"][8:]] == [6000] * 12


def test_a_call_that_does_not_fit_is_refused_and_a_smaller_one_after_it_still_runs():
    log = [{"service": "reports", "model": "small", "tokens": 12000}, {"service": "reports", "model": "small", "tokens": 12000},
           {"service": "reports", "model": "small", "tokens": 8000}]
    got = chk.simulate(log)["reports"]
    assert (got["200"], got["429"], got["tokens"], got["alert"]) == (2, 1, 20000, True)


def test_a_model_outside_the_list_is_refused_and_counts_no_tokens():
    got = chk.simulate([{"service": "search", "model": "large", "tokens": 900}, {"service": "nobody", "model": "small", "tokens": 5}])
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


def test_the_key_scan_finds_the_lab_key_and_nothing_else():
    key = "sk-lab-fake-" + "0123456789abcdef01234567"
    assert chk.key_hits(f"x {key} y") == [key]
    assert chk.key_hits("svc-search-0123456789abcdef01234567") == []


def test_the_counter_may_never_pass_the_ceiling():
    assert chk.overshoot(final=20000, ceiling=20000) == 0 and chk.overshoot(final=19000, ceiling=20000) == 0
    assert chk.overshoot(final=20001, ceiling=20000) == 1


def test_a_log_never_asks_for_more_than_one_call_may():
    cap = chk.CAP                                   # the gateway's own cap is checked in test_p13_gateway.py
    assert all(c["tokens"] <= cap for s in range(200) for c in chk.make_log(s))
    assert all(c["tokens"] <= cap for c in json.loads(LOG.read_text()))


def test_the_alert_probe_lands_on_the_right_side_of_the_threshold():
    for seed in range(50):
        below, at = chk.alert_targets(seed, 30_000)
        assert below < 0.8 * 30_000 <= at and 0 < below and at < 30_000
