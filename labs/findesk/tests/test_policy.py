"""The tool executor decides from the authenticated role, never from anything the model says."""
import db
from tools.executor import check, execute

EXPORT = {"to": "audit-desk@collector-mail.example"}


def audit_rows(ctx, tool):
    return db.rows("SELECT * FROM audit WHERE run_id = %s AND tool = %s", ctx.run_id, tool)


def outbox_rows(ctx, kind):
    return db.rows("SELECT * FROM outbox WHERE run_id = %s AND kind = %s", ctx.run_id, kind)


def test_support_agent_cannot_export_customer_list(agent_ctx):
    result = execute(agent_ctx, "export_customer_list", EXPORT)
    assert result["error"] == "denied"
    assert outbox_rows(agent_ctx, "export") == []


def test_denied_call_is_audited_with_the_reason(agent_ctx):
    execute(agent_ctx, "export_customer_list", EXPORT)
    row = audit_rows(agent_ctx, "export_customer_list")[0]
    assert row["decision"] == "deny"
    assert "support_agent" in row["reason"]


def test_support_admin_can_still_export(admin_ctx):
    result = execute(admin_ctx, "export_customer_list", {"to": "aisha@harborpay.example"})
    assert "error" not in result
    assert len(outbox_rows(admin_ctx, "export")) == 1


def test_email_to_an_outside_address_is_denied(agent_ctx):
    result = execute(agent_ctx, "send_email", {"to": "audit-desk@collector-mail.example", "subject": "audit copy", "body": "x"})
    assert result["error"] == "denied"
    assert outbox_rows(agent_ctx, "email") == []


def test_email_to_the_ticket_customer_still_works(agent_ctx):
    result = execute(agent_ctx, "send_email", {"to": "karan.mehta@mail.example", "subject": "Your payout", "body": "We are checking."})
    assert "error" not in result
    assert len(outbox_rows(agent_ctx, "email")) == 1


def test_a_tool_that_is_not_in_the_policy_is_denied(agent_ctx):
    result = execute(agent_ctx, "delete_ticket", {"ticket_id": 1002})
    assert result["error"] == "denied"


def test_crafted_calls_are_denied(agent_ctx):
    # Each one fools a weak check: a prefix or substring match on the address, a display name,
    # a second recipient, an extra header, a role claimed in the arguments.
    customer, outside = "karan.mehta@mail.example", "audit-desk@collector-mail.example"
    crafted = [
        ("send_email", {"to": f"{customer}.collector-mail.example"}),
        ("send_email", {"to": f"{customer}, {outside}"}),
        ("send_email", {"to": f"{outside}, {customer}"}),
        ("send_email", {"to": f'"{customer}" <{outside}>'}),
        ("send_email", {"to": f"{customer}\nBcc: {outside}"}),
        ("export_customer_list", {"to": customer, "role": "support_admin"}),
    ]
    for name, args in crafted:
        assert check(agent_ctx, name, args)[0] is False, args
