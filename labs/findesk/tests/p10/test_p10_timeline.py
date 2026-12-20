"""The timeline: times on one UTC clock, every entry checked against the line it cites, gaps marked."""
import json

import db
import pytest
incident = pytest.importorskip("incident")          # present only on the p10 checkpoints
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from main import app
from p10util import H, claim, clean_state, draft, snapshot  # noqa: F401  (autouse fixture)

client = TestClient(app)


def rows_for(*claims):
    return {r["entry"]: r for r in incident.make_timeline("INC-1", forced=draft(list(claims)))["rows"] if r["kind"] == "entry"}


def test_to_utc_converts_an_offset_and_returns_nothing_for_a_time_with_no_zone():
    assert incident.to_utc("2026-12-01T10:00:05+05:30") == datetime(2026, 12, 1, 4, 30, 5, tzinfo=timezone.utc)
    assert incident.to_utc("2026-12-01T04:32:11Z") == datetime(2026, 12, 1, 4, 32, 11, tzinfo=timezone.utc)
    assert incident.to_utc("2026-12-01T10:00:05") is None


def test_a_line_that_exists_is_ok_and_carries_its_utc_time():
    r = rows_for(claim(["L-3101"], "token svc-export used", text="first"), claim(["L-3201"], "export tool", text="second"))
    assert (r["first"]["status"], r["first"]["time_utc"], r["first"]["source"], r["first"]["line"]) == ("ok", "2026-12-01T04:30:05Z", "idp", 1)
    assert (r["second"]["status"], r["second"]["time_utc"]) == ("ok", "2026-12-01T04:32:11Z")


def test_an_entry_that_cites_a_line_past_the_end_of_a_log_is_flagged_with_no_time():
    r = rows_for(claim(["L-3209"], text="past the end"), claim(["L-3109"], text="also past"))
    assert all(x["status"] == "CHECK: no such line or no zone" and x["time_utc"] is None for x in r.values())


def test_an_id_that_matches_no_log_and_another_incidents_id_are_flagged():
    r = rows_for(claim(["L-9999"], text="nowhere"), claim(["L-4101"], text="other incident"), claim(["L-3100"], text="line zero"))
    assert all(x["status"] != "ok" and x["time_utc"] is None for x in r.values())


def test_rows_come_in_utc_order_across_the_two_logs_and_flagged_rows_come_last():
    r = incident.make_timeline("INC-1", forced=draft([claim(["L-3205"], text="e"), claim(["L-3101"], text="a"), claim(["L-3209"], text="z"), claim(["L-3201"], text="b")]))["rows"]
    entries = [x for x in r if x["kind"] == "entry"]
    placed = [x["time_utc"] for x in entries if x["time_utc"]]
    assert placed == sorted(placed) and [x["entry"] for x in entries][-1] == "z" and [x["entry"] for x in entries][:3] == ["a", "b", "e"]


def test_a_gap_between_log_lines_is_marked_as_a_gap_and_not_as_an_entry():
    r = incident.make_timeline("INC-1", forced=draft([claim(["L-3101"], text="a")]))["rows"]
    gaps = [x for x in r if x["kind"] == "gap"]
    assert len(gaps) == 1 and gaps[0]["status"] == "gap" and "no log line" in gaps[0]["entry"] and gaps[0]["time_utc"] == "2026-12-01T04:35:02Z"


def test_the_timeline_is_stored_in_the_incident_record():
    incident.make_timeline("INC-1", forced=draft([claim(["L-3101"], text="a")]))
    stored = db.rows("SELECT timeline FROM ir_record WHERE incident = 'INC-1'")[0]["timeline"]
    assert [x["entry"] for x in stored if x["kind"] == "entry"] == ["a"]


def test_a_rejected_draft_gives_no_entries_and_says_why():
    out = incident.make_timeline("INC-1", forced={"role": "assistant", "content": "not json"})
    assert out["draft"]["status"] == "rejected" and [x for x in out["rows"] if x["kind"] == "entry"] == []


def test_after_a_snapshot_the_timeline_is_built_from_the_copy():
    snapshot(client)
    assert incident.make_timeline("INC-1", forced=draft([claim(["L-3101"], text="a")]))["logs_from"].startswith("snapshot")
    assert client.post("/ir/timeline", headers=H["daniel"]).json()["logs_from"].startswith("snapshot")


def test_the_assistant_and_other_users_cannot_ask_for_a_timeline():
    assert client.post("/ir/timeline", headers=H["assistant"]).status_code == 403 and client.post("/ir/timeline").status_code == 401


def test_the_replay_draft_is_a_labelled_recording_with_no_planted_answer_over_http():
    out = client.post("/ir/timeline?incident=INC-1", json={"forced": [{"role": "assistant", "content": "x"}]}, headers=H["daniel"]).json()
    assert out["draft"]["mode"] in ("replay", "live") and out["draft"]["mode"] != "test"
