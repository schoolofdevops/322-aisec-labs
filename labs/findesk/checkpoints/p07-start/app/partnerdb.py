"""The partner API's database connection. It connects as findesk_partner, not as the owner, the agent or the execute path."""
import contextlib
import os
import threading
import time

import psycopg
from psycopg.rows import dict_row

DSN = os.environ["PARTNER_DATABASE_URL"]
NONCE_KEEP = 1200                 # seconds a nonce is remembered: at least twice the timestamp window (300), because a request dated 300 seconds ahead stays acceptable for 600

_local = threading.local()        # one connection per thread: request threads reuse it. A second connection per thread would double what the database must hold (limit: max_connections)


def _conn(autocommit):
    c = _local.__dict__.get("conn")
    if c is None or c.closed or c.broken:
        c = _local.conn = psycopg.connect(DSN, row_factory=dict_row, autocommit=True)
    if c.autocommit != autocommit:
        c.autocommit = autocommit
    return c


class RuleRefused(Exception):
    """A rule of the database (a check, a trigger) refused the write."""


@contextlib.contextmanager
def transaction():
    """One transaction: committed when the `with` block ends cleanly, rolled back when it raises. A rule of the database that refuses it becomes RuleRefused."""
    c = _conn(False)
    try:
        yield c
        c.commit()
    except psycopg.errors.CheckViolation as e:
        c.rollback()
        raise RuleRefused("a rule of the database refused this refund") from None
    except BaseException:
        c.rollback()
        raise
    finally:
        if not c.closed and not c.broken:
            c.autocommit = True


def one(sql, params=()):
    return _conn(True).execute(sql, params).fetchone()


def remember_nonce(key_id, nonce):
    """Store a nonce for this key. False when it was already stored. The database function drops nonces older than NONCE_KEEP, by the application's clock."""
    return _conn(True).execute("SELECT partner_remember_nonce(%s, %s, %s, %s) AS ok", (key_id, nonce, time.time(), NONCE_KEEP)).fetchone()["ok"]


def requests_in_last_minute(key_id):
    return _conn(True).execute("SELECT partner_requests_in_last_minute(%s, %s) AS n", (key_id, time.time())).fetchone()["n"]


def audit(actor, tenant_id, decision, reason, payment_id=None, detail=None):
    from psycopg.types.json import Jsonb
    _conn(True).execute("INSERT INTO partner_audit (actor, tenant_id, decision, reason, payment_id, detail) VALUES (%s, %s, %s, %s, %s, %s)",
                        (actor, tenant_id, decision, reason, payment_id, Jsonb(detail or {})))
