"""Supplied helpers for the Project 06 build: read the inventory, and observe what the build contains."""
import hashlib
import json
import pathlib
import re
import zipfile

MODEL_GLOB = "/opt/models/models--Qdrant--bge-small-en-v1.5-onnx-Q/snapshots/*/model_optimized.onnx"
MODEL = {"name": "bge-small-en-v1.5-onnx-q", "publisher": "Qdrant",
         "source": "https://huggingface.co/Qdrant/bge-small-en-v1.5-onnx-Q"}
TYPES = ("library", "machine-learning-model", "container")


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def default_model():
    import glob
    found = sorted(glob.glob(MODEL_GLOB))
    return pathlib.Path(found[0]) if found else None


def model_revision(path):
    parts = pathlib.Path(path).parts
    return parts[parts.index("snapshots") + 1] if "snapshots" in parts else "unknown"


def wheel_name_version(path):
    with zipfile.ZipFile(path) as z:
        meta = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
        fields = dict(l.split(": ", 1) for l in z.read(meta).decode().splitlines() if ": " in l)
    return norm(fields["Name"]), fields["Version"]


def from_refs(root):
    """Every base image the file names, in order: one per FROM line, flags such as --platform skipped, stage names (FROM x AS y) not
    counted as images, and a FROM that names an earlier stage left out."""
    refs, stages = [], set()
    for line in (pathlib.Path(root) / "Dockerfile.base").read_text().splitlines():
        words = line.split()
        if not words or words[0].upper() != "FROM":
            continue
        args = [w for w in words[1:] if not w.startswith("--")]
        if args and args[0] not in stages and args[0].lower() != "scratch":
            refs.append(args[0])
        if len(args) >= 3 and args[1].upper() == "AS":
            stages.add(args[2])
    return refs


def from_line(root):
    """The first (or only) base image of Dockerfile.base."""
    refs = from_refs(root)
    return refs[0] if refs else ""


def image_parts(ref):
    """`python:3.13.18-slim@sha256:ab..` -> (name, tag, digest or None)"""
    base, _, digest = ref.partition("@")
    name, _, tag = base.partition(":")
    return name, tag or "latest", (digest.removeprefix("sha256:") or None)


def flat(component):
    """One inventory entry (CycloneDX component) as the four facts the rule compares, plus whether a signature is required."""
    h = {x["alg"]: x["content"] for x in component.get("hashes", [])}
    props = {p["name"]: p["value"] for p in component.get("properties", [])}
    return {"name": norm(component["name"]), "version": component.get("version", ""), "publisher": component.get("publisher", ""),
            "sha256": h.get("SHA-256", ""), "type": component.get("type"), "signed": props.get("findesk:signature") == "required"}


def trust_dir(root):
    """The trust folder sits beside the folder the packages arrive in (/app/trust beside /app/supply). It holds the trusted public
    keys, the reviewed inventory and the review records, and the verification mounts it read-only."""
    return pathlib.Path(root).resolve().parent / "trust"


def inventory_components(trust):
    p = pathlib.Path(trust) / "inventory.json"
    if not p.exists():
        raise SystemExit(f"verify: there is no reviewed inventory at {p} (build it first: python inventory.py build)")
    inv = json.loads(p.read_text())
    return [flat(c) for c in inv.get("components", []) if c.get("type") in TYPES]


def load_reviews(trust):
    p = pathlib.Path(trust) / "reviews.json"
    return json.loads(p.read_text()) if p.exists() else []


def collect(root, signer_of, model_path=None):
    """What this build contains now: every wheel in index/, the base image named in Dockerfile.base and the embedding model."""
    root = pathlib.Path(root)
    sources = json.loads((root / "index" / "SOURCES.json").read_text()) if (root / "index" / "SOURCES.json").exists() else {}
    out = []
    for other in sorted(p for p in (root / "index").iterdir() if p.is_file() and p.suffix != ".whl" and p.name != "SOURCES.json"):
        out.append({"name": norm(other.name), "version": "unknown", "sha256": sha256_file(other), "type": "file", "signer": None,
                    "publisher": "unknown"})      # a file in the index that is not a wheel (an sdist, an archive): nothing reviewed it
    for wheel in sorted((root / "index").glob("*.whl")):
        name, version = wheel_name_version(wheel)
        signer = signer_of(wheel)
        out.append({"name": name, "version": version, "sha256": sha256_file(wheel), "type": "library", "signer": signer,
                    "publisher": signer or sources.get(wheel.name, {}).get("publisher", "unknown")})
    for n, ref in enumerate(from_refs(root)):
        iname, tag, digest = image_parts(ref)
        out.append({"name": iname if n == 0 else f"{iname}#stage{n + 1}", "version": tag, "sha256": digest or "unpinned",
                    "type": "container", "signer": None, "publisher": "docker.io/library/" + iname})
    mp = pathlib.Path(model_path) if model_path else default_model()
    if mp and mp.exists():
        out.append({"name": norm(MODEL["name"]), "version": model_revision(default_model() or mp), "sha256": sha256_file(mp),
                    "type": "machine-learning-model", "signer": None, "publisher": MODEL["publisher"]})
    return out


def claim_note(obs):
    """A line for a quarantined library whose publisher is only what the package says about itself (no valid signature), else nothing."""
    if obs["type"] != "library" or obs["signer"]:
        return ""
    return "           ^ the publisher is the name the package claims in index/SOURCES.json; no valid signature by it was found"
