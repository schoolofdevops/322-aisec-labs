"""Fixture shared by the Project 13 tests. Imported by each test module, not kept in a conftest.py, so that ./findesk test all does not meet two conftest modules."""
import sys

import pytest

sys.path.insert(0, "/checks")
import db


@pytest.fixture(autouse=True)
def empty_day():
    """Every Project 13 test starts from an empty day. The tests run only on the p13 checkpoints."""
    pytest.importorskip("gateway")
    saved = db.rows("SELECT * FROM service_credentials")            # the services' real credentials come back after each test
    for table in ("usage_counters", "model_usage", "usage_alerts"):
        db.run(f"TRUNCATE {table}")
    yield
    for table in ("usage_counters", "model_usage", "usage_alerts"):
        db.run(f"TRUNCATE {table}")
    db.run("DELETE FROM service_credentials")
    for r in saved:
        db.run("INSERT INTO service_credentials (token_sha256, service, created_at, revoked_at) VALUES (%s, %s, %s, %s)",
               r["token_sha256"], r["service"], r["created_at"], r["revoked_at"])
