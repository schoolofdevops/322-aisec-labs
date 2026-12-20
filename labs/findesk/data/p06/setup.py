#!/usr/bin/env python3
"""Put the supplied build in place under /app/supply (run by ./findesk reset p06 and ./findesk supply swap|restore).

  setup.py init      the index (real wheels from the image's wheelhouse + the look-alike findesk-textutils), last-good/ with the
                     genuine wheel and the record of the last good build, an empty signatures/, and empty trust and key folders
                     (/app/trust holds the trusted public keys, the reviewed inventory and the review records; /app/keys holds the
                     private signing key; neither is part of the folder the packages arrive in)
  setup.py swap      put the look-alike back in the index
  setup.py restore   put the genuine wheel back in the index (a copy of last-good/)
"""
import base64
import hashlib
import json
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import mkwheel

SUPPLY = pathlib.Path("/app/supply")
TRUST = pathlib.Path("/app/trust")
KEYS = pathlib.Path("/app/keys")
WHEELHOUSE = pathlib.Path("/opt/wheelhouse")
MARKER = "build-7f3a"
WHEEL = "findesk_textutils-1.0.0-py3-none-any.whl"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_sources(index):
    """index/SOURCES.json: where each wheel came from, as the package source records it."""
    sources = {}
    for f in sorted(pathlib.Path(index).glob("*.whl")):
        own = f.name.startswith("findesk_textutils")
        sources[f.name] = {"source": "local index (findesk release build)" if own else "https://pypi.org/simple/",
                           "publisher": "findesk-release" if own else "pypi.org"}
    (pathlib.Path(index) / "SOURCES.json").write_text(json.dumps(sources, indent=2) + "\n")


def clear(folder):
    for p in pathlib.Path(folder).iterdir():
        shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink()


def init():
    for d in ("index", "last-good", "signatures"):
        shutil.rmtree(SUPPLY / d, ignore_errors=True)
        (SUPPLY / d).mkdir(parents=True)
    for folder in (TRUST, KEYS):
        folder.mkdir(parents=True, exist_ok=True)
        clear(folder)
    (TRUST / "trusted").mkdir()
    for f in WHEELHOUSE.glob("*.whl"):
        shutil.copy(f, SUPPLY / "index" / f.name)
        shutil.copy(f, SUPPLY / "last-good" / f.name)
    mkwheel.build(SUPPLY / "last-good", lookalike=None)
    mkwheel.build(SUPPLY / "index", lookalike=MARKER)
    write_sources(SUPPLY / "index")
    lines = [f"# the last good build: sha256 of each wheel it installed\n"]
    lines += [f"{f.name}  sha256:{sha256(f)}\n" for f in sorted((SUPPLY / "last-good").glob("*.whl"))]
    (SUPPLY / "last-good" / "hashes.txt").write_text("".join(lines))
    (TRUST / "reviews.json").write_text("[]\n")
    for f in ("sbom.cdx.json", "observed-image.txt", "build.log", "incoming-model.onnx", "inventory-next.json"):
        (SUPPLY / f).unlink(missing_ok=True)
    shutil.rmtree(SUPPLY / "site", ignore_errors=True)
    shutil.rmtree(SUPPLY / "venv", ignore_errors=True)
    for script in ("build.sh", "release.sh"):      # a copy of the repository made without file modes (an archive) still runs
        if (SUPPLY / script).exists():
            (SUPPLY / script).chmod(0o755)


def swap():
    mkwheel.build(SUPPLY / "index", lookalike=MARKER)


def restore():
    shutil.copy(SUPPLY / "last-good" / WHEEL, SUPPLY / "index" / WHEEL)


if __name__ == "__main__":
    {"init": init, "swap": swap, "restore": restore}[sys.argv[1]]()
