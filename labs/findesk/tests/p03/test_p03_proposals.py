"""Proposals: what the agent's tool and the people's endpoint both write. These hold at the start checkpoint and must keep holding."""
import psycopg
import pytest

import db
from rutil import LEENA, PRITI, RAVI, digest_in_db, new_payment, propose


def test_a_proposal_needs_a_token(client):
    assert client.post("/refunds/proposals", json={"payment_id": 3002, "recipient": "x", "amount": 1}).status_code == 401


def test_a_proposal_records_the_requester_the_tenant_and_the_payment_currency(client):
    pay = new_payment(1)
    r = propose(client, LEENA, pay, 12000)
    assert r.status_code == 200
    row = db.rows("SELECT p.*, u.name FROM proposals p JOIN users u ON u.id = p.requested_by WHERE p.id = %s", r.json()["proposal_id"])[0]
    assert (row["name"], row["tenant_id"], row["amount"], row["currency"], row["recipient_override"]) == ("leena", 1, 12000, pay["currency"], False)


@pytest.mark.parametrize("amount", [0, -5, 12.5])
def test_the_amount_is_a_positive_integer_of_minor_units(client, amount):
    assert propose(client, LEENA, new_payment(1), amount).status_code == 422


def test_a_payment_of_another_tenant_cannot_be_proposed_and_looks_like_a_payment_that_does_not_exist(client):
    pay = new_payment(1)
    r = propose(client, RAVI, pay)
    assert r.status_code == 404 and r.json() == propose(client, RAVI, {**pay, "id": 99999999}).json()
    assert [a["reason"] for a in db.rows("SELECT reason FROM refund_audit WHERE payment_id = %s AND decision = 'refuse'", pay["id"])] == ["the payment belongs to another tenant"]


def test_an_unknown_payment_is_a_404(client):
    r = client.post("/refunds/proposals", headers=LEENA, json={"payment_id": 99999999, "recipient": "x", "amount": 1})
    assert r.status_code == 404


def test_a_proposal_cannot_be_edited_by_anyone_through_the_api(client):
    pid = propose(client, LEENA, new_payment(1), 12000).json()["proposal_id"]
    for who in (LEENA, PRITI, RAVI):
        assert client.patch(f"/refunds/proposals/{pid}", headers=who, json={"amount": 5}).status_code in (404, 405)
    assert db.rows("SELECT amount FROM proposals WHERE id = %s", pid)[0]["amount"] == 12000


def test_the_database_refuses_to_change_or_delete_a_proposal_even_for_the_owner(client):
    pid = propose(client, LEENA, new_payment(1), 12000).json()["proposal_id"]
    for sql in ("UPDATE proposals SET amount = 1 WHERE id = %s", "UPDATE proposals SET requested_by = 1 WHERE id = %s", "DELETE FROM proposals WHERE id = %s"):
        with pytest.raises(psycopg.errors.Error):
            db.run(sql, pid)
    assert db.rows("SELECT amount FROM proposals WHERE id = %s", pid)[0]["amount"] == 12000


def test_a_proposal_can_be_read_with_its_digest_by_its_own_tenant_only(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay, 12000).json()["proposal_id"]
    mine = client.get(f"/refunds/proposals/{pid}", headers=PRITI)
    assert mine.status_code == 200 and mine.json()["digest"] == digest_in_db(pid) and mine.json()["amount"] == 12000
    other = client.get(f"/refunds/proposals/{pid}", headers=RAVI)
    assert other.status_code == 404 and other.json() == client.get("/refunds/proposals/99999999", headers=RAVI).json()


def test_a_proposal_records_the_database_role_that_wrote_it(client):
    pid = propose(client, LEENA, new_payment(1)).json()["proposal_id"]
    assert db.rows("SELECT db_role FROM proposals WHERE id = %s", pid)[0]["db_role"] == "findesk_agent"


def test_a_proposal_writes_an_audit_row_through_the_agent_role(client):
    pay = new_payment(1)
    propose(client, LEENA, pay, 12000)
    row = db.rows("SELECT * FROM refund_audit WHERE payment_id = %s AND event = 'propose'", pay["id"])[0]
    assert (row["decision"], row["actor"], row["db_role"]) == ("allow", "leena", "findesk_agent")
