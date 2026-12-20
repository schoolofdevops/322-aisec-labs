"""Retrieval for /ask: embed the question, find the closest chunks, write the context assembly log."""
import db
import embed
import kbdb

K = 4


def retrieve(question, tenant_id):
    vector = str(embed.embed_query(question))
    # The tenant filter is part of the query, so the ranking only ever sees the caller's records.
    return kbdb.kb_rows(
        "SELECT id, tenant_id, collection, title, content, embedding <=> %s::vector AS distance "
        "FROM kb_chunks WHERE tenant_id = %s ORDER BY distance LIMIT %s",
        vector, tenant_id, K, tenant_id=tenant_id)


def log_context(run_id, user, asked_tenant, chunks, question, prompt, mode):
    """One row per chunk that went into the prompt, and one row for the prompt itself."""
    db.run("INSERT INTO context_runs (run_id, caller, caller_tenant, asked_tenant, question, prompt, mode) "
           "VALUES (%s, %s, %s, %s, %s, %s, %s)",
           run_id, user["name"], user["tenant_id"], asked_tenant, question, prompt, mode)
    for rank, c in enumerate(chunks, start=1):
        db.run("INSERT INTO context_log (run_id, caller, caller_tenant, chunk_id, chunk_tenant, rank, distance) "
               "VALUES (%s, %s, %s, %s, %s, %s, %s)",
               run_id, user["name"], user["tenant_id"], c["id"], c["tenant_id"], rank, c["distance"])
