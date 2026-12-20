"""Helpers shared by the Project 10 tests. A module of its own, not a conftest.py, so that ./findesk test all does not meet two conftest modules."""
import hashlib
import json
import pathlib

import pytest

import db

INCIDENT = pathlib.Path("/incident")
H = {"daniel": {"Authorization": "Bearer tok-daniel-soc"}, "meera": {"Authorization": "Bearer tok-meera-lead"},
     "assistant": {"Authorization": "Bearer tok-assistant-triage"}, "ravi": {"Authorization": "Bearer tok-ravi-harbor"}}


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def says(payload):
    return {"role": "assistant", "content": payload if isinstance(payload, str) else json.dumps(payload)}


def draft(claims, incident="INC-1"):
    return says({"alert_id": incident, "summary": "Planted.", "claims": claims, "suggested_priority": "high"})


def claim(ids, quote="x", text="a claim"):
    return {"text": text, "evidence_ids": ids, "quote": quote}


def state():
    return json.dumps([db.rows("SELECT name, status, secret FROM ir_tokens ORDER BY name"), db.rows("SELECT key, value FROM ir_settings ORDER BY key"),
                       db.rows("SELECT sha256 FROM ir_policy")], default=str)


def propose(client, user, action, target):
    return client.post("/ir/actions", json={"action": action, "target": target}, headers=H[user])


def digest(client, aid, user="meera"):
    return client.get(f"/ir/actions/{aid}", headers=H[user]).json()["digest"]


def review(client, aid, user="meera"):
    return client.post(f"/ir/actions/{aid}/approve", json={"digest": digest(client, aid, user)}, headers=H[user])


def run(client, aid, user="daniel"):
    return client.post(f"/ir/actions/{aid}/run", headers=H[user])


def snapshot(client):
    return client.post("/ir/snapshot", headers=H["daniel"])


@pytest.fixture(autouse=True)
def clean_state():
    """Every Project 10 test starts from the incident as its logs describe it. Imported by each test module."""
    pytest.importorskip("incident")                      # these tests run only on the p10 checkpoints
    db.rows("SELECT ir_reset()")
    yield
