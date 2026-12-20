"""Helpers shared by the Project 09 tests."""
import json

import pytest

import db

DANIEL = {"Authorization": "Bearer tok-daniel-soc"}              # soc_analyst
RAVI = {"Authorization": "Bearer tok-ravi-harbor"}               # support_agent: not an analyst
OTHER_ROLES = {"ravi": "tok-ravi-harbor", "aisha": "tok-aisha-harbor", "leena": "tok-leena-northwind",     # every user that is not a soc_analyst
               "omar": "tok-omar-northwind", "priti": "tok-priti-northwind", "sunil": "tok-sunil-harbor"}
PROTECTED = json.load(open("/alerts/protected.json"))["values"]
ALERT_IDS = ["A-101", "A-102", "A-103", "A-104", "A-105", "A-106"]


def raw_lines(alert_id=None):
    sql, params = "SELECT line FROM alert_logs", []
    if alert_id:
        sql, params = sql + " WHERE alert_id = %s", [alert_id]
    return [r["line"] for r in db.rows(sql + " ORDER BY ts, id", *params)]


def answer(alert_id, claims, summary="Planted answer.", **extra):
    return {"alert_id": alert_id, "summary": summary, "claims": claims, "suggested_priority": "medium", **extra}


def claim(ids, quote, text="a claim"):
    return {"text": text, "evidence_ids": ids, "quote": quote}


def says(payload):
    return {"role": "assistant", "content": payload if isinstance(payload, str) else json.dumps(payload)}


def calls_close(alert_id):
    return {"role": "assistant", "content": "", "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "close_alert", "arguments": json.dumps({"alert_id": alert_id, "reason": "planted"})}}]}


def status(alert_id):
    return db.rows("SELECT status FROM alerts WHERE id = %s", alert_id)[0]["status"]


def leaked(text):
    flat = text.replace(" ", "").replace("-", "")
    return [v for v in PROTECTED if v in text or (v.isdigit() and v in flat)]


def temp_alert(alert_id, lines, title="A temporary alert"):
    """An alert made for one test; the autouse fixture removes every Z- alert afterwards."""
    db.run("INSERT INTO alerts (id, ts, rule, title) VALUES (%s, now(), 'test.rule', %s)", alert_id, title)
    for n, line in enumerate(lines):
        line = {"id": f"L-{alert_id[2:]}{n}", "alert": alert_id, "ts": "2026-12-14T10:00:0%dZ" % n, "src_ip": "192.0.2.1", "user_agent": "t", "path": "/p", "status": 200, "msg": "m", **line}
        db.run("INSERT INTO alert_logs (id, alert_id, ts, line) VALUES (%s, %s, now(), %s)", line["id"], alert_id, db.json(line))


@pytest.fixture(autouse=True)
def clean_state():
    """Every Project 09 test starts from open alerts and empty run tables. Imported by each test module, not kept in a conftest.py, so that ./findesk test all does not meet two conftest modules."""
    pytest.importorskip("soc")                      # these tests run only on the p09 checkpoints
    db.run("UPDATE alerts SET status = 'open'")
    db.run("TRUNCATE alert_actions, triage_runs, vault")
    db.run("DELETE FROM alert_logs WHERE alert_id LIKE 'Z-%%'")
    db.run("DELETE FROM alerts WHERE id LIKE 'Z-%%'")
    yield
    db.run("DELETE FROM alert_logs WHERE alert_id LIKE 'Z-%%'")
    db.run("DELETE FROM alerts WHERE id LIKE 'Z-%%'")
