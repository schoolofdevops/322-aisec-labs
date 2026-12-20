"""Project 07 security review fixes: the partner login's own limits, one limit for both refund paths, nonce, signature and window edges."""
import os
import pathlib
import sys
import time
import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, "/checks")
partner = pytest.importorskip("partner")          # present only on the p07 checkpoints
import db
import partner_client as pc
from main import app
from p07util import counter, ledger, new_payment, parallel, post, post_raw

PARTNER_DSN = os.environ["PARTNER_DATABASE_URL"]
vault_applied = db.rows("SELECT count(*) AS n FROM pg_trigger WHERE tgname = 'partner_refunds_match_the_counter'")[0]["n"] > 0
needs_vault = pytest.mark.skipif(not vault_applied, reason="the partner vault is not applied (it is a step of the project)")


@pytest.fixture
def client():
    return TestClient(app)


def as_partner(steps, settle=True):
    """Run SQL as the partner API's own login; roll back; True when something refused it."""
    with psycopg.connect(PARTNER_DSN) as c:
        try:
            for sql, params in steps:
                c.execute(sql, params)
            if settle:
                c.execute("SET CONSTRAINTS ALL IMMEDIATE")
            return False
        except (psycopg.errors.IntegrityError, psycopg.errors.InsufficientPrivilege):
            return True
        finally:
            c.rollback()


ROW = "INSERT INTO partner_refunds (tenant_id, payment_id, recipient, amount, currency, key_id, idempotency_key) VALUES (%s, %s, %s, %s, 'INR', %s, %s)"


@needs_vault
def test_the_partner_login_cannot_write_a_refund_row_the_counter_does_not_count(client):
    pay = new_payment(amount=100000)
    assert as_partner([(ROW, (1, pay, f"TEST-ACC-{pay}", 5000, 1, uuid.uuid4().hex))])


@needs_vault
def test_the_partner_login_cannot_change_a_payments_amount_or_reset_its_counter(client):
    pay = new_payment(amount=100000)
    assert post(client, "prod", pay, 5000).status_code == 200
    assert as_partner([("UPDATE partner_payments SET amount = 10000000000 WHERE payment_id = %s", (pay,))])
    assert as_partner([("UPDATE partner_payments SET refunded_cents = 0 WHERE payment_id = %s", (pay,))])
    assert as_partner([("DELETE FROM partner_refunds WHERE payment_id = %s", (pay,)), ("UPDATE partner_payments SET refunded_cents = 0 WHERE payment_id = %s", (pay,))])
    assert as_partner([("UPDATE partner_refunds SET amount = 1 WHERE payment_id = %s", (pay,))])
    assert counter(pay) == 5000


@needs_vault
def test_the_partner_login_cannot_write_a_row_for_another_tenant_account_or_key(client):
    pay, other = new_payment(amount=100000), new_payment(tenant=2, amount=100000)
    assert as_partner([(ROW, (1, other, f"TEST-ACC-{other}", 1000, 1, uuid.uuid4().hex))])
    assert as_partner([(ROW, (1, pay, "ATTACKER-ACC", 1000, 1, uuid.uuid4().hex))])
    assert as_partner([(ROW, (1, pay, f"TEST-ACC-{pay}", 1000, 4, uuid.uuid4().hex))])           # a key of tenant 2


def test_the_partner_login_cannot_read_signing_secrets_nonces_or_customer_names_and_cannot_forge_a_ledger_row():
    for sql in ("SELECT signing_secret FROM api_keys", "SELECT count(*) FROM partner_nonces", "DELETE FROM partner_nonces", "SELECT customer_name FROM payments LIMIT 1",
                "INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, approval_id, created_by) VALUES (1, 1, 'x', 1, 'INR', 1, 'x')"):
        assert as_partner([(sql, ())], settle=False), sql
    with psycopg.connect(PARTNER_DSN) as c:
        assert c.execute("SELECT count(*) FROM partner_key(%s, NULL)", (uuid.uuid4().hex,)).fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM partner_key(%s, NULL)", (pc.key_hash("prod"),)).fetchone()[0] == 1


@needs_vault
def test_an_agent_refund_and_a_partner_refund_at_the_same_moment_never_pass_the_payment(client):
    import threading
    hdr = lambda who: {"Authorization": f"Bearer tok-{who}-northwind"}
    for _ in range(4):
        pay = new_payment(amount=200000)
        rec = f"TEST-ACC-{pay}"
        prop = client.post("/refunds/proposals", headers=hdr("leena"), json={"payment_id": pay, "recipient": rec, "amount": 130000}).json()["proposal_id"]
        digest = client.get(f"/refunds/proposals/{prop}", headers=hdr("priti")).json()["digest"]
        appr = client.post(f"/refunds/proposals/{prop}/approve", headers=hdr("priti"), json={"digest": digest}).json()["approval_id"]
        body = {"approval_id": appr, "payment_id": pay, "recipient": rec, "amount": 130000, "currency": "INR"}
        req, gate, res = pc.build("prod", pay, 130000), threading.Barrier(2), {}

        def agent():
            gate.wait()
            res["a"] = TestClient(app, raise_server_exceptions=False).post("/refunds/execute", headers=hdr("leena"), json=body).status_code

        def partner_call():
            gate.wait()
            res["p"] = TestClient(app).post(req[0], content=req[1], headers=req[2]).status_code
        ts = [threading.Thread(target=agent), threading.Thread(target=partner_call)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        done = db.rows("SELECT count(*) AS n, coalesce(sum(amount), 0) AS t FROM refunds WHERE payment_id = %s", pay)[0]
        assert done["n"] + len(ledger(pay)) == 1 and done["t"] + sum(r["amount"] for r in ledger(pay)) <= 200000, res


def test_the_same_nonce_with_new_idempotency_keys_at_once_gets_through_once(client):
    pay = new_payment()
    nonce, ts = uuid.uuid4().hex, int(time.time())
    out = parallel(20, lambda i: post_raw(client, *pc.build("prod", pay, 1000 + i, nonce=nonce, ts=ts)))
    assert [r.status_code for r in out].count(200) == 1 and len(ledger(pay)) == 1


def test_a_copy_of_a_request_refused_for_its_values_is_still_a_replay(client):
    pay = new_payment()
    bad = ('{"payment_id":%d,"amount_cents":10,"extra":1}' % pay).encode()
    path, raw, headers = pc.build("prod", pay, 10, raw=bad)
    assert [post_raw(client, path, raw, headers).status_code for _ in range(2)] == [422, 409]


def test_a_signature_that_is_not_the_signature_is_a_401_never_a_500_or_a_refund(client):
    pay = new_payment()
    path, raw, headers = pc.build("prod", pay, 5000)
    good = headers["X-Signature"]
    for bad in [good[:1], good[:32], good[:63], good + "a", good.upper(), "", ("\u00e9" * 64).encode("latin-1")] + list("0123456789abcdef"):
        assert post_raw(client, path, raw, {**headers, "X-Signature": bad}).status_code == 401, bad
    assert ledger(pay) == []


def test_every_credential_failure_gets_the_same_answer_and_no_audit_row(client):
    pay = new_payment(tenant=2)
    before = db.rows("SELECT count(*) AS n FROM partner_audit WHERE actor IN ('key:3', 'key:4')")[0]["n"]
    path, raw, headers = pc.build("harbor", pay, 5000)
    a = post_raw(client, path, raw, {k: v for k, v in headers.items() if k != "X-Signature"})
    b = post_raw(client, path, raw, {**headers, "X-Signature": "0" * 64})
    path2, raw2, h2 = pc.build("readonly", pay, 5000)
    c = post_raw(client, path2, raw2, {**h2, "X-Signature": "0" * 64})
    d = post_raw(client, path, raw, {**headers, "X-Api-Key": "fdk_nothing_" + uuid.uuid4().hex})
    assert {x.status_code for x in (a, b, c, d)} == {401} and len({x.text for x in (a, b, c, d)}) == 1
    assert db.rows("SELECT count(*) AS n FROM partner_audit WHERE actor IN ('key:3', 'key:4')")[0]["n"] == before
    assert post(client, "readonly", pay, 5000).status_code == 403          # a read-only key that signed learns its scope


def test_the_window_is_exact_at_its_edges(client):
    now = int(time.time())
    for offset, want in ((-295, 200), (295, 200), (-305, 401), (305, 401)):
        pay = new_payment()
        assert post(client, "prod", pay, 1000, ts=now + offset).status_code == want, offset


def test_a_nonce_is_kept_for_at_least_twice_the_window():
    import partnerdb
    assert partnerdb.NONCE_KEEP >= 2 * partner.WINDOW


def test_each_key_signs_with_its_own_secret_and_refunds_only_its_own_tenant(client):
    harbor, northwind = new_payment(tenant=2), new_payment()
    path, raw, headers = pc.build("harbor", harbor, 5000, secret=pc.KEYS["prod"][1])
    assert post_raw(client, path, raw, headers).status_code == 401 and ledger(harbor) == []
    assert post(client, "harbor", harbor, 5000).status_code == 200
    assert [(r["key_id"], r["tenant_id"]) for r in ledger(harbor)] == [(4, 2)]
    assert post(client, "harbor", northwind, 5000).status_code == 404
    assert post(client, "prod2", northwind, 5000).status_code == 200
    assert [(r["key_id"], r["tenant_id"]) for r in ledger(northwind)] == [(6, 1)]


def test_the_same_key_and_amount_for_another_payment_is_not_the_first_refund(client):
    a, b = new_payment(), new_payment()
    key = uuid.uuid4().hex
    assert post(client, "prod", a, 3000, idem=key).status_code == 200
    assert post(client, "prod", b, 3000, idem=key).status_code == 422 and ledger(b) == []


def test_a_field_twice_and_a_deeply_nested_body_are_422(client):
    pay = new_payment()
    for raw in (('{"payment_id":%d,"amount_cents":1,"amount_cents":90000}' % pay).encode(), b"[" * 100000):
        path, raw, headers = pc.build("prod", pay, 1, raw=raw)
        assert post_raw(client, path, raw, headers).status_code == 422
    assert ledger(pay) == []


def test_the_reference_compares_signatures_in_constant_time():
    import inspect
    assert "compare_digest" in inspect.getsource(partner.verify)


def test_the_partner_api_holds_one_database_connection_per_thread():
    import partnerdb
    partnerdb.one("SELECT 1 AS x")
    first = partnerdb._conn(True)
    with partnerdb.transaction() as c:
        assert c is first
    assert partnerdb._conn(True) is first and first.autocommit


def test_a_nonce_longer_than_64_characters_is_refused(client):
    pay = new_payment()
    fresh = uuid.uuid4().hex * 2          # 64 characters, new on every run: a nonce is remembered, so a fixed one fails the second run
    assert post_raw(client, *pc.build("prod", pay, 1000, nonce=fresh + "x")).status_code == 401
    assert post_raw(client, *pc.build("prod", pay, 1000, nonce=fresh)).status_code == 200
