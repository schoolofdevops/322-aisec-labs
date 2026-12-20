"""Local embeddings. The model is baked into the image at build time: no key and no network at run time."""
import os
import time

import db

MODEL = os.environ.get("EMBED_MODEL", "BAAI/bge-small-en-v1.5")
CACHE = os.environ.get("FASTEMBED_CACHE_PATH", "/opt/models")
_model = None


def _get():
    global _model
    if _model is None:
        from fastembed import TextEmbedding
        _model = TextEmbedding(MODEL, cache_dir=CACHE, local_files_only=True, threads=2)
    return _model


def embed_query(text):
    return list(map(float, next(iter(_get().query_embed([text])))))


def embed_passages(texts):
    return [list(map(float, v)) for v in _get().passage_embed(texts)]


def ensure(wait=60):
    """Embed every chunk that has no vector yet. Waits for the seed to finish on a fresh database."""
    deadline = time.time() + wait
    while True:
        try:
            todo = db.rows("SELECT id, title, content FROM kb_chunks WHERE embedding IS NULL ORDER BY id")
            total = db.rows("SELECT count(*) AS n FROM kb_chunks")[0]["n"]
        except Exception:
            todo, total = [], 0
        if total or time.time() > deadline:
            break
        time.sleep(1)
    if not todo:
        return 0
    vectors = embed_passages([f"{c['title']}. {c['content']}" for c in todo])
    for c, v in zip(todo, vectors):
        db.run("UPDATE kb_chunks SET embedding = %s::vector WHERE id = %s", str(v), c["id"])
    return len(todo)
