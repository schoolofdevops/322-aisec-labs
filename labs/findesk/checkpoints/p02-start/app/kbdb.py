"""The only way the application reads the knowledge table.

kb_rows() opens a short connection, runs one query and returns the rows as dicts.
"""
import os

import psycopg
from psycopg.rows import dict_row

OWNER_DSN = os.environ["DATABASE_URL"]            # the database owner: also a superuser in this lab
APP_DSN = os.environ["KB_DATABASE_URL"]           # findesk_app: a role that owns nothing and reads kb_chunks only


def kb_rows(sql, *params, tenant_id=None):
    # p02: edit here (Part D). Connect with APP_DSN and tell the database whose request this is, for this transaction only.
    with psycopg.connect(OWNER_DSN, row_factory=dict_row, autocommit=True) as c:
        return c.execute(sql, params).fetchall()
