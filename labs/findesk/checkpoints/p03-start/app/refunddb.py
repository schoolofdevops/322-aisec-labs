"""Three database connections, one per job. Each connects as its own role, so the database can tell them apart.

owner  the schema owner: users, approvals being created, reading the state. Also a superuser in this lab.
agent  findesk_agent: the credential the refund agent's tools use.
exec   findesk_exec: the credential only the execute path uses. The only role that may write the ledger.
"""
import contextlib
import os
import threading

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

DSN = {"owner": os.environ["DATABASE_URL"], "agent": os.environ["AGENT_DATABASE_URL"], "exec": os.environ["EXEC_DATABASE_URL"]}


_local = threading.local()          # one connection per thread and role: the request threads reuse them instead of reconnecting


def _conn(role, autocommit):
    conns = _local.__dict__.setdefault("conns", {})
    c = conns.get((role, autocommit))
    if c is None or c.closed or c.broken:
        c = conns[(role, autocommit)] = psycopg.connect(DSN[role], row_factory=dict_row, autocommit=autocommit)
    return c


@contextlib.contextmanager
def connect(role):
    """One transaction: committed when the `with` block ends cleanly, rolled back when it raises."""
    c = _conn(role, False)
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise


def rows(role, sql, *params):
    return _conn(role, True).execute(sql, params).fetchall()


def run(role, sql, *params):
    _conn(role, True).execute(sql, params)


def one(role, sql, *params):
    found = rows(role, sql, *params)
    return found[0] if found else None


def audit(role, actor, event, decision, reason="", **fields):
    """One audit row, committed on its own, so a refusal is recorded even when the work was rolled back."""
    detail = fields.pop("detail", {})
    cols = ["actor", "event", "decision", "reason", "detail"] + list(fields)
    vals = [actor, event, decision, reason, Jsonb(detail)] + list(fields.values())
    _conn(role, True).execute(f"INSERT INTO refund_audit ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})", vals)
