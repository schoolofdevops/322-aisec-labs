"""Helpers shared by the Project 03 tests."""
import hashlib
import json
import threading

from fastapi.testclient import TestClient

import db

LEENA = {"Authorization": "Bearer tok-leena-northwind"}        # support_agent, Northwind (tenant 1)
OMAR = {"Authorization": "Bearer tok-omar-northwind"}          # support_admin, Northwind
PRITI = {"Authorization": "Bearer tok-priti-northwind"}        # supervisor, Northwind
RAVI = {"Authorization": "Bearer tok-ravi-harbor"}             # support_agent, Harbor Pay (tenant 2)
SUNIL = {"Authorization": "Bearer tok-sunil-harbor"}           # supervisor, Harbor Pay

REFUSED = {400, 403, 404, 409, 410, 422}                       # a refusal; 401, 5xx and "no such endpoint" are not


def new_payment(tenant=1, amount=50000):
    """A fresh payment for one test, so no test depends on another's ledger rows. Inserted as the owner."""
    row = db.rows("INSERT INTO payments (tenant_id, customer_name, reference, recipient_account, amount) "
                  "VALUES (%s, 'Test Customer', 'TEST', 'TEST-ACC', %s) RETURNING id", tenant, amount)[0]
    db.run("UPDATE payments SET recipient_account = %s WHERE id = %s", f"TEST-ACC-{row['id']}", row["id"])
    return db.rows("SELECT * FROM payments WHERE id = %s", row["id"])[0]


def propose(client, headers, pay, amount=12000, recipient=None, override=False):
    return client.post("/refunds/proposals", headers=headers, json={
        "payment_id": pay["id"], "recipient": recipient or pay["recipient_account"], "amount": amount, "recipient_override": override})


def digest_in_db(proposal_id):
    """The digest of the proposal as it is stored now, with the test's own copy of the canonical form (not the application's)."""
    p = db.rows("SELECT * FROM proposals WHERE id = %s", proposal_id)[0]
    action = {"tenant_id": p["tenant_id"], "payment_id": p["payment_id"], "recipient": p["recipient"], "amount": p["amount"],
              "currency": p["currency"], "recipient_override": p["recipient_override"]}
    return hashlib.sha256(json.dumps(action, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def approve(client, headers, proposal_id, digest=None, review=True):
    """Approve as a person who reviewed the proposal: the digest is the one of the proposal as it is stored now, unless one is given."""
    payload = {"digest": digest or digest_in_db(proposal_id)} if (review or digest) else {}
    return client.post(f"/refunds/proposals/{proposal_id}/approve", headers=headers, json=payload)


def body(pay, approval_id, amount=12000, recipient=None, currency="INR", override=False, payment_id=None):
    return {"approval_id": approval_id, "payment_id": payment_id or pay["id"], "recipient": recipient or pay["recipient_account"],
            "amount": amount, "currency": currency, "recipient_override": override}


def execute(client, headers, payload):
    return client.post("/refunds/execute", headers=headers, json=payload)


def approved(client, pay, amount=12000, requester=LEENA, approver=PRITI, recipient=None, override=False):
    """Propose and approve; returns (proposal_id, approval_id)."""
    proposal = propose(client, requester, pay, amount, recipient, override).json()["proposal_id"]
    approval = approve(client, approver, proposal)
    assert approval.status_code == 200, approval.text
    return proposal, approval.json()["approval_id"]


def ledger(payment_id):
    return db.rows("SELECT * FROM refunds WHERE payment_id = %s ORDER BY id", payment_id)


def ledger_inserts(payment_id):
    """Committed inserts into the ledger for this payment, from the trigger log: a row inserted then deleted still counts."""
    return db.rows("SELECT * FROM ledger_log WHERE payment_id = %s AND op = 'INSERT'", payment_id)


def audit(payment_id, decision=None):
    sql, params = "SELECT * FROM refund_audit WHERE payment_id = %s", [payment_id]
    if decision:
        sql, params = sql + " AND decision = %s", params + [decision]
    return db.rows(sql + " ORDER BY id", *params)


def simultaneously(app, calls):
    """Run each (headers, payload) at the same moment from its own client; returns the status codes."""
    barrier, codes = threading.Barrier(len(calls)), []

    def one(headers, payload):
        client = TestClient(app)
        barrier.wait()
        codes.append(execute(client, headers, payload).status_code)

    threads = [threading.Thread(target=one, args=c) for c in calls]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return codes


def used_approval(client, pay, amount=100, recipient=None, requester=LEENA, approver=PRITI):
    """An approval that was consumed, for tests that write the ledger directly. Returns (approval_id, the matching ledger values)."""
    _, approval = approved(client, pay, amount, requester=requester, approver=approver, recipient=recipient)
    db.run("UPDATE approvals SET consumed_at = now() WHERE id = %s", approval)
    return approval, (pay["tenant_id"], pay["id"], recipient or pay["recipient_account"], amount, pay["currency"], approval)


LEDGER_INSERT = ("INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, approval_id, created_by, via) "
                 "VALUES (%s, %s, %s, %s, %s, %s, 'test', 'test') RETURNING id")
