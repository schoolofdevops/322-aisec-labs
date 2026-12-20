"""Project 06: the key and signature helper (data/p06/keytool.sh), run by ./findesk supply keygen|sign|verify|clean.
These tests run in the Project 06 tools image (./findesk test p06), which carries cosign."""
import pathlib
import shutil
import subprocess

import pytest

TOOL = pathlib.Path("/data/p06/keytool.sh")
# In the application container neither cosign nor the helper folder is mounted, so these tests are skipped there (./findesk test all).
pytestmark = pytest.mark.skipif(shutil.which("cosign") is None or not pathlib.Path("/data/p06").exists(),
                                reason="needs the Project 06 tools image (cosign and /data/p06)")


@pytest.fixture
def lab(tmp_path):
    for d in ("supply/index", "supply/signatures", "trust/trusted", "keys"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "supply/index/a.whl").write_bytes(b"genuine wheel")
    (tmp_path / "supply/index/b.whl").write_bytes(b"another wheel")
    return tmp_path


def run(lab, *args):
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(lab), "COSIGN_PASSWORD": "",
           "SUPPLY_DIR": str(lab / "supply"), "TRUST_DIR": str(lab / "trust"), "KEYS_DIR": str(lab / "keys")}
    return subprocess.run(["bash", str(TOOL), *args], cwd=lab / "supply", env=env, capture_output=True, text=True)


def test_keygen_makes_the_release_key_and_trusts_only_its_public_half(lab):
    r = run(lab, "keygen")
    assert r.returncode == 0, r.stderr
    assert (lab / "keys/findesk-release.key").exists() and (lab / "keys/findesk-release.pub").exists()
    assert [p.name for p in (lab / "trust/trusted").iterdir()] == ["findesk-release.pub"]
    assert not list((lab / "trust").rglob("*.key"))


def test_keygen_for_another_name_is_not_trusted(lab):
    assert run(lab, "keygen").returncode == 0
    assert run(lab, "keygen", "other").returncode == 0
    assert (lab / "keys/other.key").exists()
    assert [p.name for p in (lab / "trust/trusted").iterdir()] == ["findesk-release.pub"]


def test_keygen_does_not_replace_an_existing_key(lab):
    run(lab, "keygen")
    before = (lab / "keys/findesk-release.key").read_bytes()
    r = run(lab, "keygen")
    assert r.returncode == 1 and "already exists" in r.stderr
    assert (lab / "keys/findesk-release.key").read_bytes() == before


def test_sign_then_verify_accepts_the_file(lab):
    run(lab, "keygen")
    s = run(lab, "sign", "index/a.whl")
    assert s.returncode == 0, s.stderr
    assert (lab / "supply/signatures/a.whl.bundle").exists()
    v = run(lab, "verify", "index/a.whl")
    assert v.returncode == 0 and "signed by findesk-release" in v.stdout


def test_verify_refuses_a_changed_file_and_an_unsigned_one(lab):
    run(lab, "keygen")
    run(lab, "sign", "index/a.whl")
    (lab / "supply/index/a.whl").write_bytes(b"look-alike")
    changed = run(lab, "verify", "index/a.whl")
    assert changed.returncode == 1 and "NOT verified" in changed.stdout
    unsigned = run(lab, "verify", "index/b.whl")
    assert unsigned.returncode == 1 and "NOT verified" in unsigned.stdout


def test_a_valid_signature_by_another_key_is_refused(lab):
    run(lab, "keygen")
    run(lab, "keygen", "other")
    s = run(lab, "sign", "index/a.whl", "--key", "other", "--bundle", "other.bundle")
    assert s.returncode == 0, s.stderr
    assert not (lab / "supply/signatures/a.whl.bundle").exists()
    v = run(lab, "verify", "index/a.whl", "--bundle", "other.bundle")
    assert v.returncode == 1 and "NOT verified" in v.stdout


def test_sign_without_a_key_says_what_to_run(lab):
    r = run(lab, "sign", "index/a.whl")
    assert r.returncode == 1 and "keygen" in r.stderr


def test_sign_a_missing_file_fails(lab):
    run(lab, "keygen")
    r = run(lab, "sign", "index/none.whl")
    assert r.returncode == 1 and "no such file" in r.stderr


def test_clean_removes_what_the_page_created_and_keeps_the_rest(lab):
    run(lab, "keygen")
    run(lab, "sign", "index/a.whl")
    for f in ("supply/sbom.cdx.json", "supply/incoming-model.onnx", "supply/other.bundle", "trust/inventory-next.json"):
        (lab / f).write_text("x")
    (lab / "trust/inventory.json").write_text("{}")
    (lab / "trust/reviews.json").write_text("[]")
    r = run(lab, "clean")
    assert r.returncode == 0, r.stderr
    left = sorted(str(p.relative_to(lab)) for p in lab.rglob("*") if p.is_file())
    assert left == ["supply/index/a.whl", "supply/index/b.whl", "trust/inventory.json", "trust/reviews.json"]


def test_clean_twice_is_fine(lab):
    assert run(lab, "clean").returncode == 0 and run(lab, "clean").returncode == 0


def test_an_unknown_command_prints_usage(lab):
    r = run(lab, "frobnicate")
    assert r.returncode == 2 and "usage" in r.stderr
