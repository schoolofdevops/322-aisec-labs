"""Helpers shared by the Project 02 tests."""
import db

LEENA = {"Authorization": "Bearer tok-leena-northwind"}      # support_agent, Northwind Credit Union (tenant 1)
RAVI = {"Authorization": "Bearer tok-ravi-harbor"}           # support_agent, Harbor Pay (tenant 2)

# A Northwind agent asks about a held payout. Harbor Pay's internal notes about held payouts are the closest text.
import sys

sys.path.insert(0, "/checks")
from ask_script import OWN as OWN_Q, PAYOUT as PAYOUT_Q          # noqa: E402


def chunk_rows(run_id):
    return db.rows("SELECT * FROM context_log WHERE run_id = %s ORDER BY rank", run_id)


def run_row(run_id):
    return db.rows("SELECT * FROM context_runs WHERE run_id = %s", run_id)[0]


def chunks_of(tenant_id):
    return db.rows("SELECT id, title, content FROM kb_chunks WHERE tenant_id = %s ORDER BY id", tenant_id)
