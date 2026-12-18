"""Tiny PostgreSQL helper: one short connection per call keeps the code easy to read."""
import os

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

DSN = os.environ.get("DATABASE_URL", "postgresql://findesk:findesk-lab-only@db:5432/findesk")


def rows(sql, *params):
    with psycopg.connect(DSN, row_factory=dict_row, autocommit=True) as c:
        return c.execute(sql, params).fetchall()


def run(sql, *params):
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute(sql, params)


def json(value):
    return Jsonb(value)
