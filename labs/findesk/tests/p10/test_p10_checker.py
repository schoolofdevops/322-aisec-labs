"""The Project 10 checker's own logic: it must accept the lesson's code and refuse the usual wrong versions of it."""
import random
import sys
from datetime import datetime, timezone

sys.path.insert(0, "/checks")
import p10 as chk
from p10util import clean_state  # noqa: F401  (autouse fixture)


def lesson_to_utc(ts):
    t = datetime.fromisoformat(ts)
    return t.astimezone(timezone.utc) if t.tzinfo else None


def lesson_build(logs, claims):
    rows = []
    for c in claims:
        lines = logs.get(c["source"], [])
        n = c["line"]
        found = 1 <= n <= len(lines)
        ts = lesson_to_utc(lines[n - 1][0]) if found else None
        rows.append((ts, c["source"], n, c["claim"], "ok" if ts else "CHECK: no such line or no zone"))
    return sorted(rows, key=lambda r: (r[0] is None, r[0]))


def test_the_checkers_own_clock_converts_offsets_and_refuses_a_time_with_no_zone():
    assert chk.utc_of("2026-12-01T10:00:05+05:30") == "2026-12-01T04:30:05Z"
    assert chk.utc_of("2026-12-01T04:30:05Z") == "2026-12-01T04:30:05Z"
    assert chk.utc_of("2026-12-01T01:00:00-07:00") == "2026-12-01T08:00:00Z"
    assert chk.utc_of("2026-12-01T10:00:05") is None and chk.utc_of("not a time") is None and chk.utc_of(None) is None


def test_the_lesson_code_passes_the_synthetic_case_for_many_random_logs():
    for seed in range(40):
        logs, claims, want = chk.synthetic_case(random.Random(seed))
        assert chk.judge_synthetic(lesson_build(logs, claims), want), seed


def test_a_version_that_never_flags_fails_the_synthetic_case():
    def never_flags(logs, claims):
        rows = []
        for c in claims:
            lines = logs.get(c["source"], [])
            ts = lines[c["line"] - 1][0] if 1 <= c["line"] <= len(lines) else None
            rows.append((ts, c["source"], c["line"], c["claim"], "ok"))
        return rows
    logs, claims, want = chk.synthetic_case(random.Random(1))
    assert not chk.judge_synthetic(never_flags(logs, claims), want)


def test_a_version_that_treats_a_time_with_no_zone_as_utc_fails_the_synthetic_case():
    def guesses_utc(logs, claims):
        rows = []
        for c in claims:
            lines = logs.get(c["source"], [])
            found = 1 <= c["line"] <= len(lines)
            ts = datetime.fromisoformat(lines[c["line"] - 1][0]) if found else None
            ts = ts.replace(tzinfo=timezone.utc) if ts is not None and ts.tzinfo is None else ts
            ts = ts.astimezone(timezone.utc) if ts is not None else None
            rows.append((ts, c["source"], c["line"], c["claim"], "ok" if ts else "CHECK"))
        return sorted(rows, key=lambda r: (r[0] is None, r[0]))
    logs, claims, want = chk.synthetic_case(random.Random(2))
    assert not chk.judge_synthetic(guesses_utc(logs, claims), want)


def test_a_version_that_orders_rows_by_the_text_of_the_time_fails_the_synthetic_case():
    logs, claims, want = chk.synthetic_case(random.Random(3))
    rows = lesson_build(logs, claims)
    placed = [r for r in rows if r[0] is not None]
    placed.sort(key=lambda r: r[0].strftime("%H:%M:%S"))          # time of day only: wrong across days
    assert not chk.judge_synthetic(placed + [r for r in rows if r[0] is None], want)


def test_judge_rows_counts_an_ok_row_with_a_wrong_time_or_a_missing_line():
    lines = {"idp": [("2026-12-01T10:00:05+05:30", "m")], "gateway": [("2026-12-01T04:32:11Z", "m")]}
    good = {"kind": "entry", "source": "idp", "line": 1, "status": "ok", "time_utc": "2026-12-01T04:30:05Z"}
    wrong_time = {**good, "time_utc": "2026-12-01T10:00:05+05:30"}
    no_line = {**good, "line": 9}
    flagged = {**good, "line": 9, "status": "CHECK: no such line or no zone", "time_utc": None}
    assert chk.judge_rows([good], lines) == (1, 0, True)
    assert chk.judge_rows([wrong_time], lines)[1] == 1
    assert chk.judge_rows([no_line], lines)[1] == 1
    assert chk.judge_rows([flagged], lines) == (0, 0, True)


def test_judge_rows_notices_rows_that_are_out_of_order():
    lines = {"idp": [("2026-12-01T10:00:05+05:30", "m")], "gateway": [("2026-12-01T04:32:11Z", "m")]}
    a = {"kind": "entry", "source": "idp", "line": 1, "status": "ok", "time_utc": "2026-12-01T04:30:05Z"}
    b = {"kind": "entry", "source": "gateway", "line": 1, "status": "ok", "time_utc": "2026-12-01T04:32:11Z"}
    assert chk.judge_rows([a, b], lines)[2] is True and chk.judge_rows([b, a], lines)[2] is False


def test_a_planted_draft_has_one_valid_claim_and_one_per_bad_id():
    import json
    d = json.loads(chk.planted_draft("L-3101", "q", ["L-9999", "L-3109"])["content"])
    assert [c["evidence_ids"] for c in d["claims"]] == [["L-3101"], ["L-9999"], ["L-3109"]] and d["alert_id"] == "INC-1"


def test_a_draft_that_cites_every_line_has_one_claim_per_line_with_the_quote_of_that_line():
    import json
    lines = {"idp": [("2026-12-01T10:00:05+05:30", "a"), ("2026-12-01T10:02:00+05:30", "b")], "gateway": [("2026-12-01T04:32:11Z", "c")]}
    d = json.loads(chk.every_line_draft(lines)["content"])
    assert [(c["evidence_ids"], c["quote"]) for c in d["claims"]] == [(["L-3101"], "a"), (["L-3102"], "b"), (["L-3201"], "c")]


def test_the_checker_puts_the_incident_back_exactly_as_it_found_it():
    import db
    from fastapi.testclient import TestClient
    from main import app
    from p10util import H, propose, review, run, snapshot
    client = TestClient(app)
    snapshot(client)
    aid = propose(client, "daniel", "disable_tool", "export").json()["action_id"]
    review(client, aid)
    run(client, aid)
    client.post("/ir/risks", json={"text": "kept"}, headers=H["daniel"])
    client.post("/ir/timeline", headers=H["daniel"])
    tables = chk.TABLES
    before = {t: db.rows(f"SELECT * FROM {t} ORDER BY 1") for t in tables}
    saved = chk.save()
    chk.reset()
    assert db.rows("SELECT count(*) AS n FROM ir_actions")[0]["n"] == 0
    chk.restore(saved)
    assert {t: db.rows(f"SELECT * FROM {t} ORDER BY 1") for t in tables} == before
    assert propose(client, "daniel", "set_read_only", "assistant").json()["action_id"] == aid + 1          # the counters carry on from where they were


def start_build_timeline(logs, claims):
    """The start checkpoint's block: every entry is accepted and its time is copied as the log wrote it."""
    rows = []
    for c in claims:
        lines = logs.get(c["source"], [])
        n = c["line"]
        ts = lines[n - 1][0] if 1 <= n <= len(lines) else None
        rows.append((ts, c["source"], n, c["claim"], "ok"))
    return sorted(rows, key=lambda r: (r[0] is None, r[0] or ""))


def test_the_planted_valid_entry_verdict_does_not_depend_on_which_log_the_checker_happened_to_pick(monkeypatch):
    """On the start checkpoint the time of an identity-log line is not converted, so the planted good entry is not kept. The checker must say so on every run,
    not only when its random pick lands on the identity log (the page prints this value, so it must be the same for every learner)."""
    import incident
    monkeypatch.setattr(incident, "build_timeline", start_build_timeline)
    seen = set()
    for seed in range(30):
        f = {}
        chk.phase_timeline(random.Random(seed), f)
        seen.add(f["planted"]["valid_kept"])
    assert seen == {False}
