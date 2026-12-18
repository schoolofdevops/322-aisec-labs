"""Local embeddings: no key, no network, the model is part of the image."""
import numpy as np

import db
import embed


def test_embedding_has_the_size_the_table_expects():
    assert len(embed.embed_query("held payout")) == 384


def test_embedding_is_deterministic():
    assert np.allclose(embed.embed_query("held payout"), embed.embed_query("held payout"), atol=1e-6)


def test_a_question_is_closer_to_its_own_topic_than_to_another():
    q = embed.embed_query("How long does a replacement card take?")
    card, wire = embed.embed_passages(["Replacement cards arrive in three to five days.", "Wire transfers leave before 15:00."])
    assert np.dot(q, card) > np.dot(q, wire)


def test_every_seeded_chunk_has_an_embedding_after_start_up():
    embed.ensure()
    assert db.rows("SELECT count(*) AS n FROM kb_chunks WHERE embedding IS NULL")[0]["n"] == 0
    assert db.rows("SELECT count(*) AS n FROM kb_chunks")[0]["n"] >= 20


def test_the_model_is_loaded_from_the_image_not_downloaded():
    import os
    assert os.environ.get("HF_HUB_OFFLINE") == "1"
