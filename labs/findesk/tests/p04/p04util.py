import sys
sys.path.insert(0, "/checks")

"""Helpers shared by the Project 04 tests."""
import logging

import pytest

import db
import mcp_issuer

logging.getLogger("mcp.server.streamable_http_manager").setLevel(logging.WARNING)       # its "shutting down" line would end the test output

AUD = "http://localhost:8000/mcp"


def token(user="leena", aud=AUD, scope="tickets:read refunds:propose", **kw):
    return mcp_issuer.mint(aud=aud, scope=scope, user=user, **kw)


def new_payment(tenant=1, amount=50000):
    row = db.rows("INSERT INTO payments (tenant_id, customer_name, reference, recipient_account, amount) "
                  "VALUES (%s, 'Test Customer', 'TEST', 'TEST-ACC', %s) RETURNING id", tenant, amount)[0]
    db.run("UPDATE payments SET recipient_account = %s WHERE id = %s", f"TEST-ACC-{row['id']}", row["id"])
    return db.rows("SELECT * FROM payments WHERE id = %s", row["id"])[0]


_shared = {}


@pytest.fixture
def mcp(request):
    """One client for every Project 04 test module, with the application's lifespan running (the MCP session manager of the server can be
    started only once per process). Test modules get it with `from p04util import mcp`."""
    if "client" not in _shared:
        from fastapi.testclient import TestClient
        from main import app
        client = TestClient(app, base_url="http://localhost:8000")
        client.__enter__()
        request.config.add_cleanup(lambda: client.__exit__(None, None, None))      # closed when pytest shuts down, before its streams close
        _shared["client"] = client
    return _shared["client"]
