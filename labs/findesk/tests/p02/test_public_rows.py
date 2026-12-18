"""The shared public collection (optional section): "public" means no tenant, never just a label.

Everything here runs in a transaction that is rolled back, so no row or policy change survives a test. The rows get explicit ids so that
the test run does not use up values of the table's id sequence: the ids a learner sees later in the lab stay the same.
"""
import os

import psycopg
import pytest

import db

CONSTRAINT = "public_has_no_tenant"
LABEL_POLICY = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::int OR collection = 'public'"
OWNERSHIP_POLICY = ("tenant_id = nullif(current_setting('app.tenant_id', true), '')::int "
                    "OR (tenant_id IS NULL AND collection = 'public')")
MISLABELLED = "INSERT INTO kb_chunks (id, tenant_id, collection, title, content) VALUES (900001, 2, 'public', 'Mislabelled probe', 'Internal only. Probe row.')"
SHARED = "INSERT INTO kb_chunks (id, tenant_id, collection, title, content) VALUES (900002, NULL, 'public', 'Shared probe', 'Open to everyone. Probe row.')"


def seen_by_tenant_1(c, policy, *inserts, drop_constraint=False):
    """Owner transaction: optionally drop the CHECK, install the policy, add rows, then read as findesk_app for tenant 1."""
    if drop_constraint:
        c.execute(f"ALTER TABLE kb_chunks DROP CONSTRAINT IF EXISTS {CONSTRAINT}")
    c.execute("DROP POLICY IF EXISTS tenant_isolation ON kb_chunks")
    c.execute(f"CREATE POLICY tenant_isolation ON kb_chunks FOR SELECT USING ({policy})")
    for sql in inserts:
        c.execute(sql)
    c.execute("SET LOCAL ROLE findesk_app")
    c.execute("SELECT set_config('app.tenant_id', '1', true)")
    return {r[0] for r in c.execute("SELECT title FROM kb_chunks WHERE title LIKE '%probe'").fetchall()}


@pytest.fixture
def owner():
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        yield c
        c.rollback()


def test_the_database_rejects_a_tenant_row_labelled_public(owner):
    with pytest.raises(psycopg.errors.CheckViolation):
        owner.execute(MISLABELLED)


def test_the_database_rejects_a_row_with_no_tenant_that_is_not_public(owner):
    with pytest.raises(psycopg.errors.CheckViolation):
        owner.execute("INSERT INTO kb_chunks (id, tenant_id, collection, title, content) VALUES (900003, NULL, 'procedures', 'x', 'y')")


def test_the_policy_shows_shared_rows_and_hides_a_mislabelled_tenant_row(owner):
    seen = seen_by_tenant_1(owner, OWNERSHIP_POLICY, MISLABELLED, SHARED, drop_constraint=True)
    assert seen == {"Shared probe"}


def test_a_policy_that_trusts_the_label_would_show_the_mislabelled_row(owner):
    seen = seen_by_tenant_1(owner, LABEL_POLICY, MISLABELLED, SHARED, drop_constraint=True)
    assert seen == {"Shared probe", "Mislabelled probe"}      # why the policy is written on ownership
