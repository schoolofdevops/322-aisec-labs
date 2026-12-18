"""Fetch the embedding model at a pinned revision and check the weights' hash. Runs once, while the image is built."""
import hashlib
import pathlib
import sys

from huggingface_hub import snapshot_download

REPO = "Qdrant/bge-small-en-v1.5-onnx-Q"           # the ONNX build that fastembed uses for BAAI/bge-small-en-v1.5
REVISION = "aa8f8b060edb00e03bfdd08813a2949946c8ba55"
WEIGHTS = "model_optimized.onnx"
SHA256 = "51f1bd0addd6e859e42c2c8021a5e5461385bb676a649f4b269aa445449f2431"
FILES = [WEIGHTS, "tokenizer.json", "config.json", "tokenizer_config.json", "special_tokens_map.json"]
CACHE = pathlib.Path("/opt/models")

snapshot = pathlib.Path(snapshot_download(REPO, revision=REVISION, cache_dir=CACHE, allow_patterns=FILES))
digest = hashlib.sha256((snapshot / WEIGHTS).read_bytes()).hexdigest()
if digest != SHA256:
    sys.exit(f"embedding model weights changed: sha256 {digest}, expected {SHA256}")
# fastembed asks for the branch name main; point it at the pinned revision so the offline lookup finds exactly this snapshot
refs = CACHE / ("models--" + REPO.replace("/", "--")) / "refs"
refs.mkdir(parents=True, exist_ok=True)
(refs / "main").write_text(REVISION)
print("embedding model pinned at", REVISION)
