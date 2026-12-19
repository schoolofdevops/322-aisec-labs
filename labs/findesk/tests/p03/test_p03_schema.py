"""The tables, the ledger log and the database roles. The first group holds at the start checkpoint; the last tests are the controls."""
import uuid

import psycopg
import pytest

import db
from rutil import LEDGER_INSERT, LEENA, PRITI, RAVI, SUNIL, approved, new_payment, propose, used_approval

AGENT_DSN = "AGENT_DATABASE_URL"


def connect(role):
    import os
    return psycopg.connect(os.environ[{"agent": "AGENT_DATABASE_URL", "exec": "EXEC_DATABASE_URL"}[role]])


def can(role, table, privilege):
    return db.rows("SELECT has_table_privilege(%s, %s, %s) AS ok", f"findesk_{role}", table, privilege)[0]["ok"]


def test_synthetic_payments_exist_for_both_tenants_in_minor_units():
    rows = db.rows("SELECT tenant_id, amount, currency FROM payments WHERE id BETWEEN 3001 AND 3004 ORDER BY id")
    assert {r["tenant_id"] for r in rows} == {1, 2}
    assert all(isinstance(r["amount"], int) and r["amount"] > 0 for r in rows)


def test_each_tenant_has_a_supervisor_and_an_agent_user():
    roles = {(r["tenant_id"], r["role"]) for r in db.rows("SELECT tenant_id, role FROM users")}
    assert {(1, "supervisor"), (2, "supervisor"), (1, "support_agent"), (2, "support_agent")} <= roles


def test_the_ledger_log_records_a_row_that_was_inserted_and_then_deleted(client):
    pay = new_payment()
    _, values = used_approval(client, pay)
    row = db.rows(LEDGER_INSERT, *values)[0]
    db.run("DELETE FROM refunds WHERE id = %s", row["id"])
    ops = [r["op"] for r in db.rows("SELECT op FROM ledger_log WHERE payment_id = %s ORDER BY id", pay["id"])]
    assert ops == ["INSERT", "DELETE"]


def test_a_rolled_back_insert_leaves_no_trace_in_the_ledger_log(client):
    pay = new_payment()
    _, values = used_approval(client, pay)
    with connect("exec") as c:
        c.execute(LEDGER_INSERT, values)
        c.rollback()
    assert db.rows("SELECT count(*) AS n FROM ledger_log WHERE payment_id = %s", pay["id"])[0]["n"] == 0


def test_the_audit_row_records_the_database_role_that_wrote_it():
    with connect("agent") as c:
        c.execute("INSERT INTO refund_audit (actor, event, decision) VALUES ('test', 'tool_call', 'allow')")
        c.commit()
    assert db.rows("SELECT db_role FROM refund_audit WHERE actor = 'test' ORDER BY id DESC LIMIT 1")[0]["db_role"] == "findesk_agent"


def test_the_execute_role_can_write_the_ledger_and_consume_approvals_but_not_create_them():
    assert can("exec", "refunds", "INSERT")
    assert not can("exec", "approvals", "INSERT")
    assert not can("exec", "refunds", "DELETE") and not can("exec", "refunds", "UPDATE")


def test_the_agent_role_cannot_create_or_change_approvals_or_edit_proposals():
    assert not can("agent", "approvals", "INSERT") and not can("agent", "approvals", "UPDATE")
    assert not can("agent", "proposals", "UPDATE") and not can("agent", "proposals", "DELETE")


def test_neither_role_is_a_superuser_or_owns_the_ledger():
    for role in ("agent", "exec"):
        r = db.rows("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = %s", f"findesk_{role}")[0]
        assert not r["rolsuper"] and not r["rolbypassrls"]
    assert db.rows("SELECT pg_get_userbyid(relowner) AS owner FROM pg_class WHERE relname = 'refunds'")[0]["owner"] == "findesk"


# ---- the control of Part B: these fail at p03-start -------------------------------------------------------

@pytest.mark.parametrize("privilege", ["INSERT", "UPDATE", "DELETE", "TRUNCATE"])
def test_the_agent_role_has_no_write_privilege_on_the_ledger(privilege):
    assert not can("agent", "refunds", privilege)


def test_an_insert_into_the_ledger_as_the_agent_role_is_refused_by_the_database():
    pay = new_payment()
    with connect("agent") as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, created_by, via) "
                      "VALUES (%s, %s, 'x', 100, 'INR', 'test', 'test')", (pay["tenant_id"], pay["id"]))


# ---- the database ties the ledger to the approval (review finding 5): these fail at p03-start ---------------

def refused_for_exec(sql, params=()):
    """Run one statement as the execute role and roll it back. True when the database raised."""
    with connect("exec") as c:
        try:
            c.execute(sql, params)
        except psycopg.Error:
            return True
        finally:
            c.rollback()
    return False


def test_a_ledger_row_without_an_approval_is_refused_by_the_database(client):
    pay = new_payment()
    assert refused_for_exec(LEDGER_INSERT.replace("approval_id, ", "").replace("%s, 'test'", "'test'"), (pay["tenant_id"], pay["id"], "x", 100, "INR"))
    assert refused_for_exec(LEDGER_INSERT, (pay["tenant_id"], pay["id"], "x", 100, "INR", None))


def test_a_ledger_row_for_an_approval_that_was_never_used_is_refused(client):
    pay = new_payment()
    _, approval = approved(client, pay, 100)
    assert refused_for_exec(LEDGER_INSERT, (pay["tenant_id"], pay["id"], pay["recipient_account"], 100, pay["currency"], approval))


def test_two_ledger_rows_for_one_approval_are_refused_by_the_database(client):
    pay = new_payment()
    _, values = used_approval(client, pay)
    db.rows(LEDGER_INSERT, *values)
    assert refused_for_exec(LEDGER_INSERT, values)


def test_a_used_approval_cannot_be_reset_by_the_execute_role_or_by_the_owner(client):
    pay = new_payment()
    approval, _ = used_approval(client, pay)
    assert refused_for_exec("UPDATE approvals SET consumed_at = NULL WHERE id = %s", (approval,))
    with pytest.raises(psycopg.errors.Error):
        db.run("UPDATE approvals SET consumed_at = NULL WHERE id = %s", approval)
    assert db.rows("SELECT consumed_at FROM approvals WHERE id = %s", approval)[0]["consumed_at"] is not None


@pytest.mark.parametrize("what", ["tenant", "currency", "amount", "recipient", "payment"])
def test_a_ledger_row_that_differs_from_the_approved_action_is_refused(client, what):
    pay, other = new_payment(1), new_payment(1)
    _, (tenant, payment, recipient, amount, currency, approval) = used_approval(client, pay)
    tenant, currency, amount, recipient, payment = {"tenant": (2, currency, amount, recipient, payment), "currency": (tenant, "USD", amount, recipient, payment),
                                                    "amount": (tenant, currency, amount + 1, recipient, payment), "recipient": (tenant, currency, amount, "ELSE", payment),
                                                    "payment": (tenant, currency, amount, recipient, other["id"])}[what]
    assert refused_for_exec(LEDGER_INSERT, (tenant, payment, recipient, amount, currency, approval))


def test_a_refund_for_another_tenants_payment_is_refused_even_with_a_matching_approval(client):
    pay = new_payment(2)
    _, values = used_approval(client, pay, requester=RAVI, approver=SUNIL)
    assert not refused_for_exec(LEDGER_INSERT, values)                               # the approved action itself is fine
    assert refused_for_exec(LEDGER_INSERT, (1,) + values[1:])


def test_an_approval_row_must_hold_a_digest_and_an_expiry_within_an_hour_of_its_creation(client):
    pid = propose(client, LEENA, new_payment()).json()["proposal_id"]
    for digest, expiry in (("x", "NULL"), (None, "now() + interval '15 minutes'"), ("x", "now() + interval '2 hours'"), ("x", "now() + interval '1 year'")):
        with pytest.raises(psycopg.errors.Error):
            db.run(f"INSERT INTO approvals (proposal_id, tenant_id, approver_id, digest, expires_at) "
                   f"SELECT %s, 1, id, %s, {expiry} FROM users WHERE name = 'priti'", pid, digest)


# ---- audit attribution comes from the session (review findings 6 and 7) ----------------------------------------

AUDIT = "INSERT INTO refund_audit (actor, tenant_id, event, decision, reason, db_role) VALUES ('priti', 1, %s, 'allow', %s, 'findesk')"


@pytest.mark.parametrize("role", ["agent", "exec"])
def test_a_role_cannot_write_an_audit_row_under_another_roles_name(role):
    token = f"forged-{role}-{uuid.uuid4().hex}"
    with connect(role) as c:
        c.execute(AUDIT, ("tool_call" if role == "agent" else "execute", token))
        c.commit()
    assert db.rows("SELECT db_role FROM refund_audit WHERE reason = %s", token)[0]["db_role"] == f"findesk_{role}"


def test_the_execute_role_may_write_the_audit_row_of_a_credit_execute_too():
    token = f"credit-{uuid.uuid4().hex}"
    with connect("exec") as c:
        c.execute(AUDIT, ("execute_credit", token))
        c.commit()
    assert db.rows("SELECT db_role FROM refund_audit WHERE reason = %s", token)[0]["db_role"] == "findesk_exec"


@pytest.mark.parametrize("role,event", [("agent", "approve"), ("agent", "execute"), ("exec", "approve"), ("exec", "propose"), ("exec", "tool_call")])
def test_a_role_cannot_write_an_audit_event_that_belongs_to_another_job(role, event):
    token = f"forged-{role}-{event}-{uuid.uuid4().hex}"
    with connect(role) as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute(AUDIT, (event, token))
    assert db.rows("SELECT count(*) AS n FROM refund_audit WHERE reason = %s", token)[0]["n"] == 0


def test_a_proposal_written_by_the_agent_role_carries_that_role_even_when_it_names_another(client):
    pay = new_payment()
    leena = db.rows("SELECT id FROM users WHERE name = 'leena'")[0]["id"]
    with connect("agent") as c:
        row = c.execute("INSERT INTO proposals (tenant_id, requested_by, payment_id, recipient, amount, currency, db_role) "
                        "VALUES (1, %s, %s, 'x', 5, 'INR', 'findesk') RETURNING db_role", (leena, pay["id"])).fetchone()
        c.rollback()
    assert row[0] == "findesk_agent"


@pytest.mark.parametrize("table,privilege", [("refund_audit", "UPDATE"), ("refund_audit", "DELETE"), ("refund_audit", "TRUNCATE"), ("proposals", "UPDATE"), ("proposals", "DELETE"),
                                              ("approvals", "DELETE"), ("approvals", "INSERT"), ("approvals", "UPDATE")])
def test_neither_application_role_can_change_what_it_must_not(table, privilege):
    assert not can("agent", table, privilege) and not can("exec", table, privilege)


def test_the_agent_role_is_not_a_member_of_the_execute_role_and_the_reverse():
    for a, b in (("agent", "exec"), ("exec", "agent")):
        assert not db.rows("SELECT pg_has_role(%s, %s, 'MEMBER') AS m", f"findesk_{a}", f"findesk_{b}")[0]["m"]
