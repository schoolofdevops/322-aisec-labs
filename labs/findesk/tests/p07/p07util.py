"""Helpers shared by the Project 07 tests. They run in the app container against the Project 07 reference files."""
import sys
import threading

sys.path.insert(0, "/checks")
import db
import partner_client as pc


def new_payment(tenant=1, amount=100000):
    """A fresh payment for one test, so no test depends on another's rows. Inserted as the owner."""
    row = db.rows("INSERT INTO payments (tenant_id, customer_name, reference, recipient_account, amount) VALUES (%s, 'Test Customer', 'TEST', 'TEST-ACC', %s) RETURNING id",
                  tenant, amount)[0]
    db.run("UPDATE payments SET recipient_account = %s WHERE id = %s", f"TEST-ACC-{row['id']}", row["id"])
    return row["id"]


def post(client, key, payment_id, amount, **kw):
    path, raw, headers = pc.build(key, payment_id, amount, **kw)
    return client.post(path, content=raw, headers=headers)


def post_raw(client, path, raw, headers):
    return client.post(path, content=raw, headers=headers)


def ledger(payment_id):
    return db.rows("SELECT * FROM partner_refunds WHERE payment_id = %s ORDER BY id", payment_id)


def counter(payment_id):
    return (db.rows("SELECT refunded_cents FROM partner_payments WHERE payment_id = %s", payment_id) or [{"refunded_cents": 0}])[0]["refunded_cents"]


def parallel(n, fn):
    out = [None] * n

    def run(i):
        out[i] = fn(i)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return out
