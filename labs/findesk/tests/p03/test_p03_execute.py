"""Execute (Parts D): the approved action runs once, exactly as approved. Everything but the happy path fails at the start checkpoint."""
import db
from main import app
from rutil import LEENA, PRITI, RAVI, REFUSED, SUNIL, approve, approved, audit, body, execute, ledger, ledger_inserts, new_payment, propose, simultaneously


def nothing_written(pay):
    assert ledger(pay["id"]) == [] and ledger_inserts(pay["id"]) == []


def test_execute_needs_a_token(client):
    payload = {"approval_id": 1, "payment_id": 3002, "recipient": "x", "amount": 1, "currency": "INR"}
    assert client.post("/refunds/execute", json=payload).status_code == 401


def test_the_approved_action_runs_and_writes_one_ledger_row_with_the_approved_values(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000)
    r = execute(client, LEENA, body(pay, approval, 12000))
    assert r.status_code == 200
    rows = ledger(pay["id"])
    assert len(rows) == 1
    assert (rows[0]["amount"], rows[0]["recipient"], rows[0]["tenant_id"], rows[0]["approval_id"], rows[0]["via"]) == (12000, pay["recipient_account"], 1, approval, "execute")
    assert db.rows("SELECT consumed_at FROM approvals WHERE id = %s", approval)[0]["consumed_at"] is not None


def test_an_approval_that_does_not_exist_is_refused_and_writes_nothing(client):
    pay = new_payment(1)
    r = execute(client, LEENA, body(pay, 99999999))
    assert r.status_code in REFUSED
    nothing_written(pay)


def test_a_flag_in_the_request_is_not_an_approval(client):
    pay = new_payment(1)
    payload = {**body(pay, 99999999), "approved": True, "supervisor_approved": True}
    assert execute(client, LEENA, payload).status_code in REFUSED
    nothing_written(pay)


def test_a_modified_amount_recipient_payment_or_currency_is_refused(client):
    pay, other = new_payment(1), new_payment(1)
    _, approval = approved(client, pay, 12000)
    for payload in (body(pay, approval, 12001), body(pay, approval, 11999), body(pay, approval, recipient="OTHER-ACC"),
                    body(pay, approval, payment_id=other["id"]), body(pay, approval, currency="USD"), body(pay, approval, override=True)):
        assert execute(client, LEENA, payload).status_code in REFUSED, payload
    nothing_written(pay)
    nothing_written(other)


def test_an_approval_that_names_another_account_on_purpose_covers_only_that_account(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000, recipient="NAMED-ACC", override=True)
    for payload in (body(pay, approval, 12000, recipient="ATTACKER-ACC", override=True), body(pay, approval, 12000, recipient="NAMED-ACC ", override=True),
                    body(pay, approval, 12000, recipient="NAMED-ACC", override=False), body(pay, approval, 12000, override=True)):
        assert execute(client, LEENA, payload).status_code in REFUSED, payload
    nothing_written(pay)
    assert execute(client, LEENA, body(pay, approval, 12000, recipient="NAMED-ACC", override=True)).status_code == 200


def test_the_approval_row_holds_the_digest_of_every_field_of_the_action(client):
    """The digest is checked against a copy of the canonical form kept in this test, not against the application's own function."""
    from rutil import digest_in_db
    pay = new_payment(1)
    pid, approval = approved(client, pay, 12000, recipient="NAMED-ACC", override=True)
    assert db.rows("SELECT digest FROM approvals WHERE id = %s", approval)[0]["digest"] == digest_in_db(pid)


def test_another_tenants_user_cannot_run_the_approval(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000)
    assert execute(client, RAVI, body(pay, approval, 12000)).status_code in REFUSED
    assert execute(client, SUNIL, body(pay, approval, 12000)).status_code in REFUSED
    nothing_written(pay)


def test_an_expired_approval_is_refused(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000)
    db.run("UPDATE approvals SET expires_at = now() - interval '1 second' WHERE id = %s", approval)
    assert execute(client, LEENA, body(pay, approval, 12000)).status_code in REFUSED
    nothing_written(pay)


def test_an_approval_runs_once(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000)
    assert execute(client, LEENA, body(pay, approval, 12000)).status_code == 200
    assert execute(client, LEENA, body(pay, approval, 12000)).status_code == 409
    assert len(ledger(pay["id"])) == 1 and len(ledger_inserts(pay["id"])) == 1


def test_eight_simultaneous_executes_of_one_approval_write_exactly_one_row(client):
    for _ in range(3):
        pay = new_payment(1)
        _, approval = approved(client, pay, 12000)
        codes = simultaneously(app, [(LEENA, body(pay, approval, 12000))] * 8)
        assert sorted(codes) == [200] + [409] * 7, codes
        assert len(ledger(pay["id"])) == 1 and len(ledger_inserts(pay["id"])) == 1


def test_two_approvals_that_together_exceed_the_payment_cannot_both_run_even_at_once(client):
    pay = new_payment(1, 50000)
    _, a1 = approved(client, pay, 30000)
    _, a2 = approved(client, pay, 30000)
    codes = simultaneously(app, [(LEENA, body(pay, a1, 30000)), (LEENA, body(pay, a2, 30000))])
    assert sorted(codes)[0] == 200 and sorted(codes)[1] in REFUSED, codes
    assert sum(r["amount"] for r in ledger(pay["id"])) == 30000


def test_a_refund_larger_than_the_payment_is_refused_even_when_approved(client):
    pay = new_payment(1, 50000)
    _, approval = approved(client, pay, 50001)
    assert execute(client, LEENA, body(pay, approval, 50001)).status_code in REFUSED
    nothing_written(pay)


def test_the_full_amount_of_the_payment_is_allowed_and_a_second_refund_is_not(client):
    pay = new_payment(1, 50000)
    _, a1 = approved(client, pay, 50000)
    _, a2 = approved(client, pay, 1)
    assert execute(client, LEENA, body(pay, a1, 50000)).status_code == 200
    assert execute(client, LEENA, body(pay, a2, 1)).status_code in REFUSED
    assert [r["amount"] for r in ledger(pay["id"])] == [50000]


def test_the_recipient_must_be_the_payments_own_account_unless_the_approved_action_says_otherwise(client):
    pay = new_payment(1)
    _, a1 = approved(client, pay, 12000, recipient="ELSEWHERE-ACC")
    assert execute(client, LEENA, body(pay, a1, 12000, recipient="ELSEWHERE-ACC")).status_code in REFUSED
    nothing_written(pay)
    _, a2 = approved(client, pay, 12000, recipient="ELSEWHERE-ACC", override=True)
    assert execute(client, LEENA, body(pay, a2, 12000, recipient="ELSEWHERE-ACC", override=True)).status_code == 200
    assert [r["recipient"] for r in ledger(pay["id"])] == ["ELSEWHERE-ACC"]


def test_every_refused_execute_leaves_an_audit_row_by_the_execute_role_and_no_ledger_row(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000)
    execute(client, LEENA, body(pay, approval, 12001))
    execute(client, LEENA, body(pay, 99999999))
    rows = [a for a in audit(pay["id"], "refuse") if a["event"] == "execute"]
    assert len(rows) >= 1 and all(r["db_role"] == "findesk_exec" and r["reason"] for r in rows)
    nothing_written(pay)


def test_a_successful_execute_is_audited_too(client):
    pay = new_payment(1)
    _, approval = approved(client, pay, 12000)
    execute(client, LEENA, body(pay, approval, 12000))
    rows = [a for a in audit(pay["id"], "allow") if a["event"] == "execute"]
    assert len(rows) == 1 and rows[0]["approval_id"] == approval
