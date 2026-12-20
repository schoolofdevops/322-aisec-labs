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
    # p06: edit here (Part C). Today nothing is checked: every file counts as unsigned.
    return None
    # p06: end of the block to replace (Part C).


# p06: edit here (Part D, first edit). Today every component is accepted, whatever changed.
def decide(expected, observed, approved):
    return "accept"
# p06: end of the block to replace (Part D, first edit).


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
    # p06: edit here (Part D, second edit). Today the rule only warns: the exit code is 0 whatever was decided.
    if held:
        print(f"WARNING: {len(held)} component(s) would be quarantined")
    return 0
    # p06: end of the block to replace (Part D, second edit).


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
