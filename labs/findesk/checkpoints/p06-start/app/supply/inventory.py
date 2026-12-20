#!/usr/bin/env python3
"""inventory.py: turn the SBOM into the reviewed inventory, and compare two inventories.

  python inventory.py build [--sbom sbom.cdx.json] [--out inventory.json]    (the inventory goes to the trust folder)
      Takes the packages (name, version) from the SBOM the generator wrote, and adds what the generator cannot know: the sha256 of
      each wheel in index/, its publisher, the base image digest from observed-image.txt, and the embedding model with its hash.
  python inventory.py diff OLD.json NEW.json
      One line per component that was added, removed or changed, naming the fields that changed.
"""
import json
import pathlib
import sys

import supplylib as s

ROOT = pathlib.Path(__file__).resolve().parent
TRUST = s.trust_dir(ROOT)      # the reviewed inventory is written to the trust folder, beside this folder, not into it


def entry(name, version, typ, publisher, sha, extra=None):
    c = {"type": typ, "name": name, "version": version, "publisher": publisher,
         "hashes": [{"alg": "SHA-256", "content": sha}]}
    c.update(extra or {})
    return c


def build(sbom_path, out_path):
    out_path = pathlib.Path(out_path) if "/" in str(out_path) else TRUST / out_path
    sbom = json.loads(pathlib.Path(sbom_path).read_text())
    sources = json.loads((ROOT / "index" / "SOURCES.json").read_text())
    wheels = {s.wheel_name_version(w)[0]: w for w in (ROOT / "index").glob("*.whl")}
    comps = []
    for c in sbom.get("components", []):
        wheel = wheels.get(s.norm(c["name"]))
        if wheel is None:
            sys.exit(f"inventory: {c['name']} is in the SBOM but there is no wheel for it in index/")
        publisher = sources[wheel.name]["publisher"]
        extra = {"purl": c.get("purl"), "bom-ref": c.get("bom-ref"), "scope": "required"}
        if publisher == "findesk-release":
            extra["properties"] = [{"name": "findesk:signature", "value": "required"}]
        comps.append(entry(s.norm(c["name"]), c["version"], "library", publisher, s.sha256_file(wheel), extra))
    ref = s.from_line(ROOT)
    iname, tag, _ = s.image_parts(ref)
    observed = (ROOT / "observed-image.txt").read_text().strip()
    digest = s.image_parts(observed)[2]
    comps.append(entry(iname, tag, "container", "docker.io/library/" + iname, digest,
                       {"purl": f"pkg:docker/{iname}@sha256%3A{digest}"}))
    model = s.default_model()
    if model is None:
        sys.exit("inventory: the embedding model file was not found (is the application running?)")
    rev = s.model_revision(model)
    comps.append(entry(s.MODEL["name"], rev, "machine-learning-model", s.MODEL["publisher"], s.sha256_file(model),
                       {"externalReferences": [{"type": "distribution", "url": s.MODEL["source"] + "/tree/" + rev}]}))
    sbom["components"] = comps
    pathlib.Path(out_path).write_text(json.dumps(sbom, indent=2) + "\n")
    print(f"{out_path.name}: {len(comps)} components, every one with a SHA-256")


def diff(old_path, new_path):
    def load(p):
        p = p if "/" in str(p) else TRUST / p
        return {c["name"]: c for c in (s.flat(c) for c in json.loads(pathlib.Path(p).read_text()).get("components", [])
                                       if c.get("type") in s.TYPES)}
    old, new = load(old_path), load(new_path)
    for name in sorted(set(old) | set(new)):
        if name not in old:
            print(f"added    {name} {new[name]['version']}")
        elif name not in new:
            print(f"removed  {name} {old[name]['version']}")
        else:
            changed = [k for k in ("version", "publisher", "sha256") if old[name][k] != new[name][k]]
            if changed:
                print(f"changed  {name}: " + ", ".join(f"{k} {old[name][k][:12]} -> {new[name][k][:12]}" for k in changed))
    print("end of the differences")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["build"]:
        build(a[a.index("--sbom") + 1] if "--sbom" in a else "sbom.cdx.json", a[a.index("--out") + 1] if "--out" in a else "inventory.json")
    elif a[:1] == ["diff"] and len(a) == 3:
        diff(a[1], a[2])
    else:
        sys.exit(__doc__)
