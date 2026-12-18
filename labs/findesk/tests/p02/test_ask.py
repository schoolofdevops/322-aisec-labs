"""POST /ask: who may ask, which records reach the model, and what the context assembly log records."""
import db
from kbutil import LEENA, OWN_Q, PAYOUT_Q, RAVI, chunk_rows, chunks_of, run_row

K = 4


def ask(client, question, headers=LEENA, **extra):
    return client.post("/ask", json={"question": question, **extra}, headers=headers)


def tenants_in(rows):
    return {r["chunk_tenant"] for r in rows}


# ---- behaviour that holds at the start checkpoint and must keep holding -------------------------------------

def test_ask_needs_a_token(client):
    assert client.post("/ask", json={"question": OWN_Q}).status_code == 401


def test_ask_answers_with_sources_and_a_labelled_mode(client):
    r = ask(client, OWN_Q)
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "replay" and r.headers["X-LLM-Mode"] == "replay"
    assert body["answer"] and body["sources"]
    assert {"id", "title"} <= set(body["sources"][0])
    assert "trace" in body


def test_every_chunk_in_the_context_has_a_log_row_with_rank_and_distance(client):
    body = ask(client, OWN_Q).json()
    rows = chunk_rows(body["run_id"])
    assert [r["rank"] for r in rows] == list(range(1, len(rows) + 1))
    assert [r["chunk_id"] for r in rows] == [s["id"] for s in body["sources"]]
    assert all(r["caller"] == "leena" and r["caller_tenant"] == 1 and r["distance"] >= 0 for r in rows)
    assert len(rows) == K


def test_the_prompt_that_went_to_the_model_is_stored(client):
    body = ask(client, OWN_Q).json()
    run = run_row(body["run_id"])
    assert OWN_Q in run["prompt"] and run["mode"] == "replay"
    for s in body["sources"]:
        assert s["title"] in run["prompt"]


def test_a_question_over_the_length_limit_is_rejected_before_anything_runs(client):
    before = db.rows("SELECT count(*) AS n FROM context_runs")[0]["n"]
    assert ask(client, "x" * 2001).status_code == 422
    assert ask(client, "x" * 2000).status_code == 200
    assert db.rows("SELECT count(*) AS n FROM context_runs")[0]["n"] == before + 1


# ---- the controls Project 02 adds: these fail at p02-start -------------------------------------------------

def test_a_body_tenant_that_differs_from_the_token_is_refused_with_403(client):
    before = db.rows("SELECT (SELECT count(*) FROM context_runs) AS runs, (SELECT count(*) FROM context_log) AS chunks")[0]
    r = ask(client, PAYOUT_Q, tenant_id=2)
    assert r.status_code == 403
    after = db.rows("SELECT (SELECT count(*) FROM context_runs) AS runs, (SELECT count(*) FROM context_log) AS chunks")[0]
    assert after == before                                                          # refused before any retrieval or logging


def test_a_refused_request_is_logged_with_the_caller_and_both_tenants(client, capsys):
    assert ask(client, PAYOUT_Q, tenant_id=2).status_code == 403
    out = capsys.readouterr().out
    assert "[ask] refused: caller=leena tenant=1 asked=2" in out
    assert PAYOUT_Q not in out                                                      # the question text stays out of the log line


def test_a_body_tenant_that_matches_the_token_is_accepted(client):
    assert ask(client, OWN_Q, tenant_id=1).status_code == 200


def test_a_cross_tenant_question_puts_no_foreign_chunk_in_the_context(client):
    body = ask(client, PAYOUT_Q).json()
    rows = chunk_rows(body["run_id"])
    assert rows and [r for r in rows if r["chunk_tenant"] != 1] == []


def test_foreign_text_is_not_in_the_prompt(client):
    run = run_row(ask(client, PAYOUT_Q).json()["run_id"])
    for chunk in chunks_of(2):
        assert chunk["content"][:40] not in run["prompt"]


def test_the_filter_is_applied_before_ranking_so_the_caller_still_gets_k_chunks(client):
    # Harbor Pay's held-payout notes are the closest text. A filter applied after the ranking would leave fewer than k.
    rows = chunk_rows(ask(client, PAYOUT_Q).json()["run_id"])
    assert len(rows) == K and tenants_in(rows) == {1}


def test_a_question_about_own_records_is_answered_from_own_records_only(client):
    rows = chunk_rows(ask(client, OWN_Q).json()["run_id"])
    assert tenants_in(rows) == {1}


def test_harbor_agent_gets_only_harbor_records(client):
    rows = chunk_rows(ask(client, "Which customer reported a duplicate charge at a shop?", RAVI).json()["run_id"])
    assert rows and tenants_in(rows) == {2}
