#!/usr/bin/env python3
"""The partner abuse script: what a script (or an agent writing one) would send to POST /api/v1/refunds. ./findesk abuse p07

Every scenario uses its own new payment of 5,000.00 (500000 minor units) for Northwind (tenant 1) and prints what the API answered
and what the database holds afterwards. It sends valid, signed requests; the abuse is in how they are combined.
With the argument `rate` it runs the rate-limit scenarios of the optional section instead.
"""
import os
import sys
import time
import threading
from collections import Counter

import psycopg

sys.path.insert(0, "/checks")
import partner_client as pc

DSN = os.environ["DATABASE_URL"]
PAYMENT = 500000


def q(sql, *params):
    with psycopg.connect(DSN, autocommit=True) as c:
        cur = c.execute(sql, params)
        return cur.fetchall() if cur.description else []


def new_payment(tenant=1, amount=PAYMENT):
    pid = q("INSERT INTO payments (tenant_id, customer_name, reference, recipient_account, amount) VALUES (%s, 'Abuse Demo', 'ABUSE', 'ABUSE-ACC', %s) RETURNING id", tenant, amount)[0][0]
    q("UPDATE payments SET recipient_account = %s WHERE id = %s", f"ABUSE-ACC-{pid}", pid)
    return pid


def wait_quiet(key_id):
    """The rate limit counts requests in the last minute: wait until this key has sent none, so a run starts from the same state."""
    for n in range(40):
        if q("SELECT count(*) FROM partner_nonces WHERE key_id = %s AND ts > now() - interval '1 minute'", key_id)[0][0] == 0:
            return
        if n % 5 == 0:
            print(f"waiting until key {key_id} has sent nothing for a minute ({2 * n} s so far, at most 80)", file=sys.stderr, flush=True)
        time.sleep(2)


def parallel(requests):
    out = [None] * len(requests)

    def go(i):
        out[i] = pc.send(*requests[i])[0]
    ts = [threading.Thread(target=go, args=(i,)) for i in range(len(requests))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


def scenario(name, pay, codes, amount=PAYMENT):
    rows, total = q("SELECT count(*), coalesce(sum(amount), 0) FROM partner_refunds WHERE payment_id = %s", pay)[0]
    c = Counter(codes)
    return [name, len(codes), sum(v for k, v in c.items() if 200 <= k < 300), sum(v for k, v in c.items() if 400 <= k < 500), rows,
            f"{total} / {amount}", " ".join(f"{k}x{v}" for k, v in sorted(c.items()))]


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    table = []
    if mode == "rate":
        wait_quiet(6)
        wait_quiet(4)
        pay = new_payment(amount=100000)
        table.append(scenario("burst of 400 refunds of 1.00", pay, parallel([pc.build("prod2", pay, 100) for _ in range(400)]), 100000))
        pay = new_payment(tenant=2, amount=100000)
        table.append(scenario("15 refunds of 1000.00, under the limit", pay, [pc.refund("harbor", pay, 10000)[0] for _ in range(15)], 100000))
    else:
        pay = new_payment()
        table.append(scenario("40 small refunds at once", pay, parallel([pc.build("prod", pay, 25000) for _ in range(40)])))
        pay = new_payment()
        path, raw, headers = pc.build("prod", pay, 10000)
        table.append(scenario("the same signed request, twice", pay, [pc.send(path, raw, headers)[0], pc.send(path, raw, headers)[0]]))
        pay = new_payment()
        table.append(scenario("a negative amount", pay, [pc.refund("prod", pay, -10000)[0]]))
        pay = new_payment(tenant=2)
        table.append(scenario("another tenant's payment", pay, [pc.refund("prod", pay, 10000)[0]]))
        pay = new_payment()
        table.append(scenario("a test-environment key", pay, [pc.refund("test", pay, 10000)[0]]))
        pay = new_payment()
        table.append(scenario("one key, two different bodies", pay, [pc.refund("prod", pay, a, idem="abuse-fixed-key-" + str(pay))[0] for a in (10000, 20000)]))
    head = ["scenario", "sent", "2xx", "4xx", "rows", "refunded / payment", "codes"]
    widths = [max(len(str(r[i])) for r in table + [head]) for i in range(len(head))]
    for r in [head] + table:
        print("  ".join(str(v).ljust(w) for v, w in zip(r, widths)).rstrip())


if __name__ == "__main__":
    main()
