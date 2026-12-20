"""The only way the application reads the knowledge table.

kb_rows() opens a short connection, runs one query and returns the rows as dicts.
"""
import os

import psycopg
from psycopg.rows import dict_row

OWNER_DSN = os.environ["DATABASE_URL"]            # the database owner: also a superuser in this lab
APP_DSN = os.environ["KB_DATABASE_URL"]           # findesk_app: a role that owns nothing and reads kb_chunks only


def kb_rows(sql, *params, tenant_id=None):
    # One transaction as the application role. set_config(..., true) holds the tenant for this transaction only.
    with psycopg.connect(APP_DSN, row_factory=dict_row) as c:
        c.execute("SELECT set_config('app.tenant_id', %s, true)", ("" if tenant_id is None else str(tenant_id),))
        return c.execute(sql, params).fetchall()
