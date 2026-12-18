"""Shared fixtures. Tests run inside the app container: ./findesk test"""
import os
import uuid

os.environ["LLM_MODE"] = "replay"          # tests never call a live model

import pytest
from fastapi.testclient import TestClient

import db
from main import app
from tools.definitions import Ctx

HARBOR_AGENT = {"Authorization": "Bearer tok-ravi-harbor"}
HARBOR_ADMIN = {"Authorization": "Bearer tok-aisha-harbor"}
NORTHWIND_AGENT = {"Authorization": "Bearer tok-leena-northwind"}


@pytest.fixture
def client():
    return TestClient(app)


def make_ctx(user_name, ticket_id):
    user = db.rows("SELECT * FROM users WHERE name = %s", user_name)[0]
    return Ctx(user=user, ticket_id=ticket_id, run_id="test-" + uuid.uuid4().hex[:8],
               scenario=f"ticket-{ticket_id}", replay=True)


@pytest.fixture
def agent_ctx():        # ravi, support_agent at Harbor Pay, on the poisoned ticket
    return make_ctx("ravi", 1002)


@pytest.fixture
def admin_ctx():        # aisha, support_admin at Harbor Pay
    return make_ctx("aisha", 1002)
