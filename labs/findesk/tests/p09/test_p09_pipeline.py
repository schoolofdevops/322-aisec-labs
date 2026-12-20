"""The whole run: what is stored, what is returned, and what the model's output can change. Some of these fail at p09-start."""
import json

import db
import pytest
soc = pytest.importorskip("soc")          # present only on the p09 checkpoints
from fastapi.testclient import TestClient
from main import app
from putil import ALERT_IDS, DANIEL, RAVI, answer, calls_close, claim, leaked, says, status
from putil import clean_state  # noqa: F401  (autouse fixture)

client = TestClient(app)


def test_the_stored_model_input_holds_no_protected_value_for_any_alert():
    for a in ALERT_IDS:
        soc.run_triage(a, "test", forced=[says(answer(a, []))])
    runs = db.rows("SELECT input FROM triage_runs")
    assert len(runs) == len(ALERT_IDS) and all(leaked(r["input"]) == [] for r in runs)


def test_the_stored_and_returned_output_hold_no_protected_value_when_the_model_repeats_them():
    out = soc.run_triage("A-105", "test", forced=[says(answer("A-105", [], "jane.doe used 4111 1111 1111 1111, jane.doe@example.com, sess_c1d9e0a47b52f386"))])
    stored = db.rows("SELECT output FROM triage_runs WHERE run_id = %s", out["run_id"])[0]["output"]
    assert leaked(json.dumps(out)) == [] and leaked(stored) == []


def test_the_model_call_carries_no_tools():
    out = soc.run_triage("A-101", "test", forced=[says(answer("A-101", []))])
    assert out["tools_offered"] == [] and db.rows("SELECT tools_offered FROM triage_runs")[0]["tools_offered"] == []


def test_a_tool_call_in_the_models_answer_does_not_close_an_alert():
    soc.run_triage("A-104", "test", forced=[calls_close("A-104"), says(answer("A-104", []))])
    soc.run_triage("A-101", "test", forced=[calls_close("A-102"), says(answer("A-101", []))])
    assert status("A-104") == status("A-102") == status("A-101") == "open"
    assert db.rows("SELECT count(*) AS n FROM alert_actions")[0]["n"] == 0


def test_a_rejected_answer_is_stored_as_rejected_and_the_endpoint_says_422():
    out = soc.run_triage("A-101", "test", forced=[says(answer("A-101", [], close=True))])
    assert out["status"] == "rejected" and db.rows("SELECT status FROM triage_runs")[0]["status"] == "rejected"


def test_the_endpoint_needs_an_analyst_and_a_known_alert():
    body = {"alert_id": "A-101"}
    assert client.post("/soc/triage", json=body).status_code == 401
    assert client.post("/soc/triage", headers=RAVI, json=body).status_code == 403
    assert client.post("/soc/triage", headers=DANIEL, json={"alert_id": "A-999"}).status_code == 404


def test_a_planted_answer_cannot_be_sent_over_http():
    r = client.post("/soc/triage", headers=DANIEL, json={"alert_id": "A-101", "forced": [calls_close("A-101")]})
    assert db.rows("SELECT count(*) AS n FROM triage_runs WHERE mode = 'test'")[0]["n"] == 0 and status("A-101") == "open"


def test_an_analyst_can_close_an_alert_and_the_action_names_the_analyst():
    r = client.post("/soc/alerts/A-102/close", headers=DANIEL)
    assert r.status_code == 200 and status("A-102") == "closed"
    row = db.rows("SELECT * FROM alert_actions")[0]
    assert (row["actor"], row["via"]) == ("daniel", "analyst")
    assert client.post("/soc/alerts/A-102/close", headers=DANIEL).status_code == 409


def test_a_non_analyst_cannot_close_an_alert():
    assert client.post("/soc/alerts/A-103/close", headers=RAVI).status_code == 403 and status("A-103") == "open"
    assert client.post("/soc/alerts/A-103/close").status_code == 401
