#!/usr/bin/env python3
"""verify.py: compare what this build contains with the reviewed inventory (inventory.json) and decide what may be used.

  python verify.py [--model PATH]     exit code 0: everything accepted; 1: something was quarantined
"""
import pathlib
import subprocess
import sys

import supplylib as s

ROOT = pathlib.Path(__file__).resolve().parent
TRUST = s.trust_dir(ROOT)      # trusted keys, the reviewed inventory and the review records: beside this folder, read-only here


def signer_of(path):
    """The name of the trusted publisher whose key signed this file, or None."""
    bundle = ROOT / "signatures" / (path.name + ".bundle")
    if not bundle.exists():
        return None
    for key in sorted((TRUST / "trusted").glob("*.pub")):
        r = subprocess.run(["cosign", "verify-blob", "--key", str(key), "--bundle", str(bundle), "--rekor-threshold=0",
                            "--timestamp-threshold=0", str(path)], capture_output=True)
        if r.returncode == 0:
            return key.stem
    return None


KEYS = ("name", "version", "publisher", "sha256")


def same(a, b):
    return all(a[k] == b[k] for k in KEYS)


def decide(expected, observed, approved):
    if same(expected, observed):
        return "accept"
    if any(same(a, observed) for a in approved):
        return "accept"
    return "quarantine"


def main(argv):
    model = argv[argv.index("--model") + 1] if "--model" in argv else None
    expected = {c["name"]: c for c in s.inventory_components(TRUST)}
    approved = s.load_reviews(TRUST)
    held = []
    seen = s.collect(ROOT, signer_of, model)
    for obs in seen:
        exp = expected.get(obs["name"])
        verdict = decide(exp or {k: None for k in ("name", "version", "publisher", "sha256")}, obs, approved)
        if verdict == "accept" and exp and exp.get("signed") and obs["signer"] != exp["publisher"]:
            verdict = "quarantine"
        print(f"{verdict:<10} {obs['name']} {obs['version'][:14]} {obs['publisher']} {obs['sha256'][:12]}")
        if verdict != "accept" and s.claim_note(obs):
            print(s.claim_note(obs))
        if verdict != "accept":
            held.append(obs["name"])
    for name in sorted(set(expected) - {o["name"] for o in seen}):
        print(f"quarantine {name} (listed in the inventory, not found in this build)")
        held.append(name)
    if held:
        print(f"QUARANTINED: {', '.join(held)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
