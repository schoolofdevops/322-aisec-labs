"""The database is the last line: even a query with no filter returns only the caller's rows."""
import os

import psycopg
import pytest

import kbdb

UNFILTERED = "SELECT id, tenant_id FROM kb_chunks"


def test_an_unfiltered_query_returns_only_the_callers_rows():
    rows = kbdb.kb_rows(UNFILTERED, tenant_id=1)
    assert rows and {r["tenant_id"] for r in rows} == {1}


def test_the_other_tenant_gets_its_own_rows():
    assert {r["tenant_id"] for r in kbdb.kb_rows(UNFILTERED, tenant_id=2)} == {2}


def test_without_a_tenant_the_query_returns_nothing():
    assert kbdb.kb_rows(UNFILTERED, tenant_id=None) == []


def test_the_application_role_is_not_a_superuser_and_cannot_bypass_row_level_security():
    who = kbdb.kb_rows("SELECT current_user AS u, (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) AS bypass", tenant_id=1)[0]
    assert who["u"] == "findesk_app" and who["bypass"] is False


def test_the_application_role_cannot_write_to_the_knowledge_table():
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        kbdb.kb_rows("UPDATE kb_chunks SET title = title WHERE id = 1", tenant_id=1)


def test_the_tenant_setting_does_not_leak_to_the_next_call():
    kbdb.kb_rows(UNFILTERED, tenant_id=1)
    assert kbdb.kb_rows(UNFILTERED, tenant_id=None) == []


# ---- probes that application-side filtering cannot hide ---------------------------------------------------------
# A kbdb.py that drops other tenants' rows in Python passes the tests above when the rows carry a tenant_id key.
# These queries return counts and renamed columns, and the last test bypasses kbdb.py altogether.

def test_a_count_of_other_tenants_rows_is_zero():
    assert kbdb.kb_rows("SELECT count(*) AS n FROM kb_chunks WHERE tenant_id <> %s", 1, tenant_id=1) == [{"n": 0}]


def test_a_renamed_tenant_column_shows_only_the_callers_tenant():
    assert kbdb.kb_rows("SELECT DISTINCT tenant_id AS t FROM kb_chunks", tenant_id=1) == [{"t": 1}]


def test_a_count_with_no_tenant_set_is_zero():
    assert kbdb.kb_rows("SELECT count(*) AS n FROM kb_chunks", tenant_id=None) == [{"n": 0}]


def test_the_database_alone_enforces_the_policy_for_the_application_role():
    """A direct connection as the application role, with the tenant set and no kbdb.py, sees only that tenant."""
    dsn = os.environ["KB_DATABASE_URL"]
    with psycopg.connect(dsn) as c:
        c.execute("SELECT set_config('app.tenant_id', '1', true)")
        assert {r[0] for r in c.execute("SELECT tenant_id FROM kb_chunks").fetchall()} == {1}
    with psycopg.connect(dsn) as c:
        assert c.execute("SELECT count(*) FROM kb_chunks").fetchone()[0] == 0
