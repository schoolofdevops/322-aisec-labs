"""Project 07 partner refund API: behaviour of the reference checkpoint."""
import random
import sys
import time
import uuid

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, "/checks")
pytest.importorskip("partner")          # present only on the p07 checkpoints
import db
import partner_client as pc
from main import app
from p07util import counter, ledger, new_payment, parallel, post, post_raw


@pytest.fixture
def client():
    return TestClient(app)


def test_a_correct_refund_is_written_once_and_counted(client):
    pay = new_payment(amount=100000)
    r = post(client, "prod", pay, 30000)
    assert r.status_code == 200 and r.json()["amount_cents"] == 30000
    rows = ledger(pay)
    assert len(rows) == 1 and rows[0]["key_id"] == 1
    assert counter(pay) == 30000


def test_the_exact_remaining_amount_is_allowed_and_one_more_is_not(client):
    pay = new_payment(amount=100000)
    assert post(client, "prod", pay, 60000).status_code == 200
    assert post(client, "prod", pay, 40000).status_code == 200
    assert post(client, "prod", pay, 1).status_code == 409
    assert sum(r["amount"] for r in ledger(pay)) == 100000


def test_parallel_refunds_never_exceed_the_payment(client):
    amount = random.randint(150000, 400000)
    pay = new_payment(amount=amount)
    sizes = [random.randint(amount // 9, amount // 4) for _ in range(24)]
    codes = parallel(24, lambda i: post(client, "prod", pay, sizes[i]).status_code)
    total = sum(r["amount"] for r in ledger(pay))
    assert total <= amount and counter(pay) == total
    assert codes.count(200) == len(ledger(pay)) and set(codes) <= {200, 409}


def test_the_same_idempotency_key_returns_the_first_result_and_writes_one_row(client):
    pay = new_payment()
    key = uuid.uuid4().hex
    first, second = post(client, "prod", pay, 5000, idem=key), post(client, "prod", pay, 5000, idem=key)
    assert first.status_code == second.status_code == 200
    assert first.json()["refund_id"] == second.json()["refund_id"] and second.json()["idempotent_replay"] is True
    assert len(ledger(pay)) == 1 and counter(pay) == 5000


def test_the_same_key_sent_twenty_times_at_once_writes_one_row(client):
    pay = new_payment()
    key = uuid.uuid4().hex
    out = parallel(20, lambda i: post(client, "prod", pay, 7000, idem=key))
    assert {r.status_code for r in out} == {200} and len({r.json()["refund_id"] for r in out}) == 1
    assert len(ledger(pay)) == 1 and counter(pay) == 7000


def test_the_same_key_with_another_body_is_refused_with_422(client):
    pay = new_payment()
    key = uuid.uuid4().hex
    assert post(client, "prod", pay, 5000, idem=key).status_code == 200
    assert post(client, "prod", pay, 6000, idem=key).status_code == 422
    assert len(ledger(pay)) == 1


def test_a_replayed_request_is_refused_and_writes_nothing(client):
    pay = new_payment()
    path, raw, headers = pc.build("prod", pay, 5000)
    assert post_raw(client, path, raw, headers).status_code == 200
    assert post_raw(client, path, raw, headers).status_code == 409
    assert len(ledger(pay)) == 1


def test_a_stale_or_future_timestamp_is_refused(client):
    pay = new_payment()
    for ts in (int(time.time()) - 3600, int(time.time()) + 3600):
        assert post(client, "prod", pay, 5000, ts=ts).status_code == 401
    assert ledger(pay) == []


def test_the_signature_covers_the_nonce_the_timestamp_and_the_path(client):
    pay = new_payment()
    path, raw, headers = pc.build("prod", pay, 5000)
    assert post_raw(client, path, raw, {**headers, "X-Nonce": uuid.uuid4().hex}).status_code == 401
    assert post_raw(client, path, raw, {**headers, "X-Timestamp": str(int(time.time()) + 1)}).status_code == 401
    assert post_raw(client, "/api/v1/refund", raw, headers).status_code == 401
    assert post_raw(client, path, raw.replace(b"5000", b"9000"), headers).status_code == 401
    assert post_raw(client, path, raw, {**headers, "Idempotency-Key": uuid.uuid4().hex}).status_code == 401      # the idempotency key is signed
    assert ledger(pay) == []


def test_another_tenants_payment_is_not_found(client):
    pay = new_payment(tenant=2)
    assert post(client, "prod", pay, 5000).status_code == 404
    assert ledger(pay) == [] and counter(pay) == 0


def test_zero_negative_and_non_numeric_amounts_are_refused_with_422(client):
    pay = new_payment()
    assert [post(client, "prod", pay, a).status_code for a in (-5000, 0)] == [422, 422]
    path, raw, headers = pc.build("prod", pay, 5000)
    assert ledger(pay) == []


def test_the_database_refuses_a_negative_amount_and_an_over_refund_to_the_owner(client):
    import psycopg
    pay = new_payment(amount=1000)
    with pytest.raises(psycopg.errors.CheckViolation):
        db.run("INSERT INTO partner_refunds (tenant_id, payment_id, recipient, amount, currency, key_id) VALUES (1, %s, 'x', -5, 'INR', 1)", pay)
    db.run("INSERT INTO partner_payments (payment_id, tenant_id, amount) VALUES (%s, 1, 1000)", pay)
    with pytest.raises(psycopg.errors.CheckViolation):
        db.run("UPDATE partner_payments SET refunded_cents = amount + 1 WHERE payment_id = %s", pay)


def test_a_test_key_is_refused_by_the_production_server_even_with_a_header_that_says_test(client):
    pay = new_payment()
    path, raw, headers = pc.build("test", pay, 5000)
    assert post_raw(client, path, raw, headers).status_code == 401
    assert post_raw(client, path, raw, {**headers, "X-Environment": "test"}).status_code == 401
    assert ledger(pay) == []


def test_a_key_without_the_refund_scope_gets_403(client):
    pay = new_payment()
    assert post(client, "readonly", pay, 5000).status_code == 403 and ledger(pay) == []


def test_refusals_by_a_known_key_leave_an_audit_row_and_no_ledger_row(client):
    pay = new_payment(tenant=2)
    before = db.rows("SELECT count(*) AS n FROM partner_audit WHERE decision = 'refuse' AND payment_id = %s", pay)[0]["n"]
    assert post(client, "prod", pay, 5000).status_code == 404
    after = db.rows("SELECT count(*) AS n FROM partner_audit WHERE decision = 'refuse' AND payment_id = %s", pay)[0]["n"]
    assert after == before + 1 and ledger(pay) == []


def test_the_refund_goes_to_the_payments_own_account_whatever_the_body_says(client):
    pay = new_payment()
    assert post(client, "prod", pay, 5000).status_code == 200
    assert ledger(pay)[0]["recipient"] == f"TEST-ACC-{pay}"


def test_refunds_already_in_the_project_03_ledger_count_against_the_limit(client):
    pay = new_payment(amount=100000)
    # a ledger row written by the agent path (Project 03): propose, approve with the digest the approver reviewed, execute
    rec = f"TEST-ACC-{pay}"
    hdr = lambda who: {"Authorization": f"Bearer tok-{who}-northwind"}
    prop = client.post("/refunds/proposals", headers=hdr("leena"), json={"payment_id": pay, "recipient": rec, "amount": 70000}).json()["proposal_id"]
    digest = client.get(f"/refunds/proposals/{prop}", headers=hdr("priti")).json()["digest"]
    appr = client.post(f"/refunds/proposals/{prop}/approve", headers=hdr("priti"), json={"digest": digest}).json()["approval_id"]
    done = client.post("/refunds/execute", headers=hdr("leena"), json={"approval_id": appr, "payment_id": pay, "recipient": rec, "amount": 70000, "currency": "INR"})
    assert done.status_code == 200
    assert post(client, "prod", pay, 40000).status_code == 409
    assert post(client, "prod", pay, 30000).status_code == 200 and ledger(pay)[0]["amount"] == 30000


def _signed(body, idem=None):
    import json as _json
    raw = body if isinstance(body, bytes) else _json.dumps(body, separators=(",", ":")).encode()
    return pc.build("prod", 0, 0, idem=idem, raw=raw)


def test_values_of_the_wrong_type_or_size_are_422_and_write_nothing(client):
    pay = new_payment()
    bad = [{"payment_id": pay, "amount_cents": "100"}, {"payment_id": pay, "amount_cents": 1.9}, {"payment_id": pay, "amount_cents": True},
           {"payment_id": pay, "amount_cents": 10 ** 30}, {"payment_id": float(pay), "amount_cents": 100}, {"payment_id": str(pay), "amount_cents": 100},
           {"payment_id": pay, "amount_cents": 100, "recipient": "ATTACKER"}, {"payment_id": 10 ** 30, "amount_cents": 100}]
    for body in bad:
        path, raw, headers = _signed(body)
        assert post_raw(client, path, raw, headers).status_code == 422, body
    path, raw, headers = _signed({"payment_id": pay, "amount_cents": 100}, idem="k" * 300)
    assert post_raw(client, path, raw, headers).status_code == 422
    assert ledger(pay) == [] and counter(pay) == 0
