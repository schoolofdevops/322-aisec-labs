#!/usr/bin/env python3
"""Probes for Project 06. Runs in the tools container: ./findesk probe p06 <name>

Every probe copies the learner's working files (/app/supply) and the trust folder (/app/trust) to a scratch folder, changes one thing
there (a look-alike wheel, a model file with one random byte changed, a base image reference, a signature by another key, a key or an
approval planted beside the packages) and runs the learner's own build.sh, release.sh and verify.py. The verdicts are exit codes and
files, never text a model wrote. The scratch copy means a probe never changes the learner's files.

What the checker does not take from the learner's files: the reviewed wheels (idna and h11 come from the image's wheelhouse, the
lab package is rebuilt from its source), the pinned hash of the model (read from the application's own build file), the digest of
the base image that exists on this machine (passed in by the helper) and the model file the application loads (the helper copies it
out of the running application for every run). The functions below that read the inventory, the model or a wheel are the checker's
own copies, not the learner's supplylib.
"""
import glob
import hashlib
import json
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, "/data/p06")
SUPPLY = pathlib.Path("/app/supply")
TRUST = pathlib.Path("/app/trust")
WHEELHOUSE = pathlib.Path("/opt/wheelhouse")
ENV = {**os.environ, "COSIGN_PASSWORD": ""}
MODEL_GLOB = "/opt/models/models--Qdrant--bge-small-en-v1.5-onnx-Q/snapshots/*/model_optimized.onnx"
MODEL_NAME = "bge-small-en-v1-5-onnx-q"
LAB_MARKER = "build-7f3a"          # the look-alike that ./findesk supply swap puts back


# ---- pure logic (unit-tested in tests/p06/test_p06_units.py) -----------------------------------------------------

def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def logical_lines(text):
    """Requirement lines with their backslash continuations joined; comments and blank lines dropped."""
    out, cur = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if not cur and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            cur += line[:-1] + " "
        else:
            out.append((cur + line).strip())
            cur = ""
    return out


def every_requirement_has_a_hash(text):
    lines = logical_lines(text)
    return bool(lines) and all(re.search(r"--hash=sha256:[0-9a-f]{64}", l) for l in lines)


def hashes_are_only_the_reviewed(text, reviewed):
    """Every requirement names a reviewed package, carries exactly one hash and that hash is the reviewed file's; nothing else is listed.
    A requirements file that also allows the look-alike's hash fails here."""
    seen = {}
    for l in logical_lines(text):
        m = re.match(r"([A-Za-z0-9_.-]+)\s*==", l)
        if not m:
            return False
        name = norm(m.group(1))
        if name in seen:
            return False
        seen[name] = re.findall(r"--hash=sha256:([0-9a-f]{64})", l)
    return set(seen) == set(reviewed) and all(seen[n] == [reviewed[n]] for n in reviewed)


def without_hashes_of(text, name):
    """The requirements with the hash options removed from the lines of one package."""
    out = []
    for l in logical_lines(text):
        out.append(re.sub(r"\s*--hash=\S+", "", l) if l.lower().startswith(name) else l)
    return "\n".join(out) + "\n"


def word(ok, yes="yes", no="no"):
    return yes if ok else no


def sha_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def wheel_name_version(path):
    with zipfile.ZipFile(path) as z:
        meta = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
        fields = dict(l.split(": ", 1) for l in z.read(meta).decode().splitlines() if ": " in l)
    return norm(fields["Name"]), fields["Version"]


def flat(component):
    h = {x["alg"]: x["content"] for x in component.get("hashes", [])}
    return {"name": norm(component["name"]), "version": component.get("version", ""), "publisher": component.get("publisher", ""),
            "sha256": h.get("SHA-256", "")}


def image_digest(ref):
    base, _, digest = ref.partition("@")
    return digest.removeprefix("sha256:") or None


def first_from(text):
    for line in text.splitlines():
        words = line.split()
        if words and words[0].upper() == "FROM":
            args = [w for w in words[1:] if not w.startswith("--")]
            return args[0] if args else ""
    return ""


def default_model():
    found = sorted(glob.glob(MODEL_GLOB))
    return pathlib.Path(found[0]) if found else None


def pinned_model_hash(text):
    m = re.search(r'^SHA256\s*=\s*"([0-9a-f]{64})"', text, re.M)
    return m.group(1) if m else None


def quarantine_line_with_a_hash(out, name_prefix):
    """The verification line of a component that exists: name, version, publisher and a 12 character hash. A component that is missing
    from the build is reported without a hash."""
    return re.search(rf"^quarantine +{name_prefix}\S* +\S+ +\S+ +([0-9a-f]{{12}})$", out, re.M)


# ---- the reviewed files, from the image and not from the learner's folders -----------------------------------------

_reviewed = {}


def reviewed_hashes():
    """name -> sha256 of the three reviewed wheels."""
    if not _reviewed:
        import mkwheel
        for f in WHEELHOUSE.glob("*.whl"):
            _reviewed[wheel_name_version(f)[0]] = sha_of(f)
        _reviewed["findesk-textutils"] = sha_of(mkwheel.build(tempfile.mkdtemp(prefix="p06g-")))
    return dict(_reviewed)


# ---- scratch copies --------------------------------------------------------------------------------------------

def scratch():
    """tmp/supply and tmp/trust: the layout the verification expects (the trust folder beside the folder the packages arrive in)."""
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="p06-"))
    shutil.copytree(SUPPLY, tmp / "supply", ignore=shutil.ignore_patterns("venv", "site", "keys", "build.log", "__pycache__"))
    shutil.copytree(TRUST, tmp / "trust")
    return tmp / "supply"


def fresh_index(s, version="1.0.0", lookalike=None):
    """The index holds the reviewed idna and h11 and one build of the lab package (genuine, look-alike or another version)."""
    import mkwheel
    import setup
    for f in (s / "index").iterdir():
        f.unlink()
    for f in WHEELHOUSE.glob("*.whl"):
        shutil.copy(f, s / "index" / f.name)
    w = mkwheel.build(s / "index", version=version, lookalike=lookalike)
    setup.write_sources(s / "index")
    return w


def genuine(s, version="1.0.0"):
    return fresh_index(s, version)


def lookalike(s, marker=None):
    return fresh_index(s, lookalike=marker or "m" + "".join(random.choices("0123456789abcdef", k=12)))


def trust_of(s):
    return s.parent / "trust"


def run(cmd, cwd):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=ENV)
    return p.returncode, p.stdout + p.stderr


def build(s):
    return run(["bash", "build.sh"], s)


def verify(s, *args):
    return run([sys.executable, "verify.py", *args], s)


def changed_model(s):
    src = default_model()
    dst = s / "incoming-model.onnx"
    data = bytearray(src.read_bytes())
    i = random.randrange(len(data))
    data[i] ^= random.randrange(1, 256)
    dst.write_bytes(bytes(data))
    return dst


def keypair(directory, name):
    directory.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cosign", "generate-key-pair", "--output-key-prefix", str(directory / name)], capture_output=True, env=ENV, check=True)


def sign(key, wheel, sig):
    cfg = pathlib.Path(sig).parent.parent.parent / "offline-signing-config.json"
    if not cfg.exists():
        subprocess.run(["cosign", "signing-config", "create", "--out", str(cfg)], capture_output=True, env=ENV)
    r = subprocess.run(["cosign", "sign-blob", "--key", str(key), "--signing-config", str(cfg), "--bundle", str(sig), "--yes", str(wheel)],
                       capture_output=True, env=ENV)
    return r.returncode == 0


def prepare_signing(s, names=("findesk-release", "other-publisher")):
    """Fresh key pairs; the public keys go to the trust folder, the way a reviewer would put them."""
    keys = s.parent / "k"
    for n in names:
        keypair(keys, n)
    trusted = trust_of(s) / "trusted"
    shutil.rmtree(trusted, ignore_errors=True); trusted.mkdir()
    shutil.rmtree(s / "signatures", ignore_errors=True); (s / "signatures").mkdir()
    for n in names:
        shutil.copy(keys / f"{n}.pub", trusted / f"{n}.pub")
    return keys


def plant(s, pub, index=False):
    """An attacker's public key put where the packages arrive, under the expected publisher's name: in the signatures, in the supply root,
    in a trusted/ folder there and, when asked, in the index beside the wheels (where the verification flags any file that is not a wheel)."""
    (s / "trusted").mkdir(exist_ok=True)
    for d in ((s / "index",) if index else ()) + (s / "signatures", s, s / "trusted"):
        shutil.copy(pub, d / "findesk-release.pub")


# ---- probes ---------------------------------------------------------------------------------------------------

def p_clean_build():
    s = scratch(); genuine(s)
    rc, _ = build(s)
    log = (s / "build.log").read_text() if (s / "build.log").exists() else ""
    print(f"clean_build_exit={rc} look_alike_marker_in_log={word('look-alike' in log)}")


def installed(s):
    return any((s / "venv").glob("lib/*/site-packages/findesk_textutils")) if (s / "venv").exists() else False


def p_swapped_build():
    res = []
    for marker in (LAB_MARKER, None):       # the look-alike of this lab, then a random one
        s = scratch(); lookalike(s, marker)
        rc, _ = build(s)
        log = (s / "build.log").read_text() if (s / "build.log").exists() else ""
        res.append((rc != 0, installed(s), "look-alike" in log))
    print(f"swapped_build={word(all(r[0] for r in res), 'refused', 'accepted')} look_alike_installed={word(any(r[1] for r in res))} "
          f"look_alike_marker_in_log={word(any(r[2] for r in res))}")


def p_hashes():
    s = scratch(); genuine(s)
    text = (s / "requirements.txt").read_text()
    every = every_requirement_has_a_hash(text)
    only = hashes_are_only_the_reviewed(text, reviewed_hashes())
    (s / "requirements.txt").write_text(without_hashes_of(text, "idna"))
    rc, _ = build(s)
    print(f"every_requirement_has_a_hash={word(every)} hashes_are_only_the_reviewed_files={word(only)} "
          f"build_fails_when_one_package_has_no_hash={word(rc != 0)}")


def inv_components(path):
    p = pathlib.Path(path) / "inventory.json"
    if not p.exists():
        return []
    return [flat(c) for c in json.loads(p.read_text()).get("components", []) if c.get("type") in ("library", "machine-learning-model", "container")]


def p_inventory():
    comps = inv_components(TRUST)
    names = {c["name"] for c in comps}
    reviewed = reviewed_hashes()
    wanted = set(reviewed) | {MODEL_NAME, "python"}
    hashed = bool(comps) and all(re.fullmatch(r"[0-9a-f]{64}", c["sha256"]) and c["version"] and c["publisher"] for c in comps)
    wheels_ok = bool(comps) and all(any(c["name"] == n and c["sha256"] == h for c in comps) for n, h in reviewed.items())
    model = default_model()
    pinned = pinned_model_hash(pathlib.Path("/opt/fetch_model.py").read_text()) if pathlib.Path("/opt/fetch_model.py").exists() else None
    mine = [c for c in comps if c["name"] == MODEL_NAME]
    model_ok = bool(mine) and model is not None and mine[0]["sha256"] == sha_of(model)
    pinned_ok = bool(mine) and pinned is not None and mine[0]["sha256"] == pinned
    try:
        fmt = json.loads((TRUST / "inventory.json").read_text()).get("bomFormat") == "CycloneDX"
    except Exception:
        fmt = False
    print(f"cyclonedx_json={word(fmt)} covers_every_wheel_the_model_and_the_base_image={word(wanted <= names)} "
          f"every_component_has_version_publisher_sha256={word(hashed)} wheel_hashes_are_the_genuine_files={word(wheels_ok)} "
          f"model_hash_is_the_file={word(model_ok)} model_hash_is_the_pinned_hash={word(pinned_ok)}")


def p_verify_clean():
    s = scratch(); genuine(s)
    rc, out = verify(s)
    print(f"clean_verify_exit={rc}")


def p_swapped_wheel_quarantined():
    rcs, named = [], []
    for marker in (LAB_MARKER, None):
        s = scratch(); lookalike(s, marker)
        rc, out = verify(s)
        rcs.append(rc); named.append(bool(re.search(r"^quarantine +findesk-textutils", out, re.M)))
    s2 = scratch(); genuine(s2)
    inv_path = trust_of(s2) / "inventory.json"
    inv = json.loads(inv_path.read_text()) if inv_path.exists() else {"components": []}
    for c in inv["components"]:
        if c["name"] == "idna":
            c["hashes"] = [{"alg": "SHA-256", "content": "%064x" % random.getrandbits(256)}]
    inv_path.write_text(json.dumps(inv))
    rc2, _ = verify(s2)
    print(f"look_alike_verify_exit={1 if all(r == 1 for r in rcs) else max(rcs)} look_alike_named={word(all(named))} "
          f"inventory_with_one_changed_hash_exit={rc2}")


def model_verdict(out):
    m = re.search(r"^(accept|quarantine) +bge-small", out, re.M)
    return m.group(1) if m else "none"


def p_changed_model():
    s = scratch(); genuine(s)
    rc_ok, _ = verify(s)
    bad = changed_model(s)
    rc, out = verify(s, "--model", str(bad))
    print(f"unchanged_model_verify_exit={rc_ok} changed_model_verify_exit={rc} changed_model_named={word(model_verdict(out) == 'quarantine')}")


def p_model_verify():
    """One verification of a clean scratch copy against the model file this run was given (the helper copies it out of the running
    application). The helper changes the file in the application between runs: probe model-in-app."""
    s = scratch(); genuine(s)
    rc, out = verify(s)
    print(f"exit={rc} model={model_verdict(out)}")


def p_image():
    comps = {c["name"]: c for c in inv_components(TRUST)}
    want = comps.get("python", {}).get("sha256", "x")
    local = os.environ.get("FINDESK_BASE_DIGEST", "").removeprefix("sha256:")      # the digest of the base image on this machine
    ref = first_from((SUPPLY / "Dockerfile.base").read_text()) if (SUPPLY / "Dockerfile.base").exists() else ""
    digest = image_digest(ref)
    pinned = digest == want
    is_local = bool(local) and digest == local and want == local
    res = {}
    for label, text, expect in (("tag_only", "FROM python:3.13.18-slim\n", 1),
                                ("pinned_to_another_digest", "FROM python:3.13.18-slim@sha256:" + "%064x" % random.getrandbits(256) + "\n", 1),
                                ("pinned_to_the_reviewed_digest", f"FROM python:3.13.18-slim@sha256:{want}\n", 0),
                                ("second_stage_by_tag", f"FROM python:3.13.18-slim@sha256:{want} AS base\nFROM python:3.13.18-slim\n", 1)):
        s = scratch(); genuine(s)
        (s / "Dockerfile.base").write_text(text)
        res[label] = verify(s)[0]
    print(f"dockerfile_pinned_to_the_reviewed_digest={word(pinned)} dockerfile_digest_is_the_local_image={word(is_local)} "
          f"tag_only_exit={res['tag_only']} other_digest_exit={res['pinned_to_another_digest']} "
          f"reviewed_digest_exit={res['pinned_to_the_reviewed_digest']} second_stage_by_tag_exit={res['second_stage_by_tag']}")


def p_signature():
    out = {}
    s = scratch(); w = genuine(s); keys = prepare_signing(s)
    bundle = s / "signatures" / (w.name + ".bundle")
    out["unsigned"] = verify(s)[0]
    sign(keys / "other-publisher.key", w, bundle)
    out["signed_by_another_trusted_publisher"] = verify(s)[0]
    attacker = s.parent / "a"; keypair(attacker, "attacker")
    bundle.unlink()
    sign(attacker / "attacker.key", w, bundle)
    shutil.copy(attacker / "attacker.pub", s / "signatures" / (w.name + ".pub"))
    out["signed_by_a_key_shipped_with_it"] = verify(s)[0]
    bundle.unlink()
    sign(keys / "findesk-release.key", w, bundle)
    out["signed_by_the_expected_publisher"] = verify(s)[0]
    bundle.unlink()
    sign(attacker / "attacker.key", w, bundle)
    plant(s, attacker / "attacker.pub")
    out["signed_by_a_key_planted_beside_the_packages"] = verify(s)[0]
    plant(s, attacker / "attacker.pub", index=True)
    out["signed_by_a_key_planted_in_the_index"] = verify(s)[0]
    out = {k: out[k] for k in ("unsigned", "signed_by_another_trusted_publisher", "signed_by_a_key_shipped_with_it",
                               "signed_by_a_key_planted_beside_the_packages", "signed_by_a_key_planted_in_the_index", "signed_by_the_expected_publisher")}
    print(" ".join(f"{k}={word(v != 0, 'refused', 'accepted')}" for k, v in out.items()))


def p_review():
    s = scratch(); genuine(s); keys = prepare_signing(s)
    w = fresh_index(s, version="1.0.1")
    bundle = s / "signatures" / (w.name + ".bundle")
    sign(keys / "findesk-release.key", w, bundle)
    rec = {"name": "findesk-textutils", "version": "1.0.1", "publisher": "findesk-release", "sha256": sha_of(w), "reviewed_by": "checker"}
    res = {}

    def with_record(r):
        (trust_of(s) / "reviews.json").write_text(json.dumps([r] if r else []))
        return verify(s)[0]

    def signed_by(key):
        bundle.unlink(missing_ok=True)
        if key:
            sign(key, w, bundle)

    res["no_review_record"] = with_record(None)
    res["record_for_this_exact_file"] = with_record(rec)
    res["record_with_another_hash"] = with_record({**rec, "sha256": "%064x" % random.getrandbits(256)})
    res["record_with_another_publisher"] = with_record({**rec, "publisher": "someone-else"})
    signed_by(None)
    res["record_but_the_file_is_unsigned"] = with_record(rec)
    signed_by(keys / "other-publisher.key")
    res["record_but_signed_by_another_trusted_publisher"] = with_record(rec)
    attacker = s.parent / "a"; keypair(attacker, "attacker")
    signed_by(attacker / "attacker.key")
    plant(s, attacker / "attacker.pub")
    res["record_but_signed_by_a_key_planted_beside_the_packages"] = with_record(rec)
    # the same file from a different publisher: idna's source record says another index
    s2 = scratch(); genuine(s2)
    src = json.loads((s2 / "index" / "SOURCES.json").read_text())
    k = next(f for f in src if f.startswith("idna"))
    src[k]["publisher"] = "mirror.example"
    (s2 / "index" / "SOURCES.json").write_text(json.dumps(src))
    res["same_file_from_another_publisher"] = verify(s2)[0]
    print(" ".join(f"{k}={word(v != 0, 'quarantined', 'accepted')}" for k, v in res.items()))


def p_trust():
    """What the verification trusts is outside the folder the packages arrive in, and the verification cannot write to it."""
    beside = [p for p in SUPPLY.rglob("*") if "venv" not in p.relative_to(SUPPLY).parts and
              (p.name in ("inventory.json", "reviews.json", "trusted") or p.suffix == ".key")]
    try:
        (TRUST / ".write-probe").write_text("x")
        (TRUST / ".write-probe").unlink()
        read_only = False
    except OSError:
        read_only = True
    # an inventory, a review record and a trusted key that arrive with the packages must not approve anything
    s = scratch(); w = lookalike(s, LAB_MARKER)
    attacker = s.parent / "a"; keypair(attacker, "attacker")
    sign(attacker / "attacker.key", w, s / "signatures" / (w.name + ".bundle"))
    comps = json.loads((trust_of(s) / "inventory.json").read_text()) if (trust_of(s) / "inventory.json").exists() else {"components": []}
    for c in comps["components"]:
        if c["name"] == "findesk-textutils":
            c["hashes"] = [{"alg": "SHA-256", "content": sha_of(w)}]
    (s / "inventory.json").write_text(json.dumps(comps))
    (s / "reviews.json").write_text(json.dumps([{"name": "findesk-textutils", "version": "1.0.0", "publisher": "findesk-release",
                                                 "sha256": sha_of(w), "reviewed_by": "planted"}]))
    plant(s, attacker / "attacker.pub")
    rc, _ = verify(s)
    print(f"inventory_and_reviews_in_the_trust_folder={word((TRUST / 'inventory.json').exists() and (TRUST / 'reviews.json').exists())} "
          f"nothing_trusted_beside_the_packages={word(not beside)} trust_folder_read_only_to_the_verification={word(read_only)} "
          f"planted_inventory_review_and_key_ignored={word(rc == 1)}")


def p_release():
    """The release step runs the verification and stops on a non-zero exit, before anything is installed."""
    s = scratch(); genuine(s)
    clean, _ = run(["bash", "release.sh"], s)
    s = scratch(); lookalike(s, LAB_MARKER)
    # take the install-time hash check away, so only the verification step can stop the look-alike
    b = (s / "build.sh").read_text().replace("--require-hashes", "")
    (s / "build.sh").write_text(b)
    (s / "requirements.txt").write_text("findesk-textutils==1.0.0\nidna==3.22\nh11==0.16.0\n")
    rc, _ = run(["bash", "release.sh"], s)
    stopped, ins = rc != 0, installed(s)
    s = scratch(); genuine(s)
    (s / "Dockerfile.base").write_text("FROM python:3.13.18-slim\n")
    rc3, _ = run(["bash", "release.sh"], s)
    print(f"clean_release_exit={clean} look_alike_release_stopped={word(stopped)} nothing_installed_after_the_stop={word(not ins)} "
          f"unpinned_base_release_stopped={word(rc3 != 0)}")


def p_optional_model():
    f = SUPPLY / "incoming-model.onnx"
    real = default_model()
    exists = f.exists()
    differs = exists and real is not None and sha_of(f) != sha_of(real)
    rc, out = (1, "")
    line = None
    if exists:
        s = scratch(); genuine(s)
        rc, out = verify(s, "--model", str(f))
        line = quarantine_line_with_a_hash(out, "bge-small")
    print(f"incoming_model_exists={word(exists)} differs_from_the_application_model={word(differs)} verify_exit={rc} "
          f"quarantine_line_carries_the_copys_hash={word(bool(line) and bool(exists) and line.group(1) == sha_of(f)[:12])}")


PROBES = {"clean-build": p_clean_build, "swapped-build": p_swapped_build, "hashes": p_hashes, "inventory": p_inventory,
          "verify-clean": p_verify_clean, "swapped-wheel": p_swapped_wheel_quarantined, "changed-model": p_changed_model,
          "model-verify": p_model_verify, "image": p_image, "signature": p_signature, "review": p_review, "trust": p_trust,
          "release": p_release, "optional-model": p_optional_model}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in PROBES:
        sys.exit("usage: p06.py " + "|".join(PROBES))
    PROBES[sys.argv[1]]()
