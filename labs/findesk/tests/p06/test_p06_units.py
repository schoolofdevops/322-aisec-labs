"""Project 06: the lab-only wheel, the supplied helpers and the checker's own logic."""
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile

import pytest

sys.path.insert(0, "/data/p06")
sys.path.insert(0, "/app/supply")
sys.path.insert(0, "/checks")
# These tests run in the Project 06 tools image (./findesk test p06). In the application container neither the lab-only
# package source nor the supplied build is mounted, so the module is skipped there (./findesk test all).
mkwheel = pytest.importorskip("mkwheel")
s = pytest.importorskip("supplylib")
import p06 as chk


def test_the_genuine_wheel_is_the_same_bytes_every_time():
    a = mkwheel.build(tempfile.mkdtemp())
    b = mkwheel.build(tempfile.mkdtemp())
    assert a.read_bytes() == b.read_bytes()


def test_the_look_alike_has_the_same_name_and_version_and_differs_by_one_line():
    g = mkwheel.build(tempfile.mkdtemp())
    l = mkwheel.build(tempfile.mkdtemp(), lookalike="abc")
    assert g.name == l.name and g.read_bytes() != l.read_bytes()
    assert s.wheel_name_version(g) == s.wheel_name_version(l) == ("findesk-textutils", "1.0.0")
    a = zipfile.ZipFile(g).read("findesk_textutils/__init__.py").decode().splitlines()
    b = zipfile.ZipFile(l).read("findesk_textutils/__init__.py").decode().splitlines()
    assert [x for x in b if x not in a] == ['print("findesk-textutils: look-alike build, marker abc")']


def test_names_are_compared_the_way_pip_compares_them():
    assert s.norm("Findesk_TextUtils") == "findesk-textutils" == s.norm("findesk.textutils")


def test_an_image_reference_is_split_into_name_tag_and_digest():
    assert s.image_parts("python:3.13.18-slim") == ("python", "3.13.18-slim", None)
    assert s.image_parts("python:3.13.18-slim@sha256:" + "ab" * 32) == ("python", "3.13.18-slim", "ab" * 32)


def test_the_requirement_lines_are_read_with_their_continuations():
    text = "# c\nidna==3.22 \\\n    --hash=sha256:" + "a" * 64 + "\nh11==0.16.0\n"
    assert chk.logical_lines(text) == ["idna==3.22  --hash=sha256:" + "a" * 64, "h11==0.16.0"]
    assert not chk.every_requirement_has_a_hash(text)
    assert chk.every_requirement_has_a_hash("a==1 --hash=sha256:" + "a" * 64 + "\n")
    assert not chk.every_requirement_has_a_hash("")


def test_removing_the_hashes_of_one_package_leaves_the_others():
    t = "idna==3.22 --hash=sha256:" + "a" * 64 + "\nh11==0.16.0 --hash=sha256:" + "b" * 64 + "\n"
    out = chk.without_hashes_of(t, "idna")
    assert "idna==3.22\n" in out and "b" * 64 in out and "a" * 64 not in out


def test_the_flat_form_of_an_inventory_entry_has_the_four_facts():
    f = s.flat({"type": "library", "name": "Idna", "version": "3.22", "publisher": "pypi.org", "hashes": [{"alg": "SHA-256", "content": "ff"}]})
    assert (f["name"], f["version"], f["publisher"], f["sha256"], f["signed"]) == ("idna", "3.22", "pypi.org", "ff", False)


# ---- review fixes ---------------------------------------------------------------------------------------------

REVIEWED = {"findesk-textutils": "a" * 64, "idna": "b" * 64, "h11": "c" * 64}


def reqs(**hashes):
    return "".join(f"{n}==1 \\\n    " + " \\\n    ".join(f"--hash=sha256:{h}" for h in hs) + "\n" for n, hs in hashes.items())


def test_only_the_reviewed_hash_per_package_passes_the_hash_check():
    good = reqs(**{"findesk-textutils": ["a" * 64], "idna": ["b" * 64], "h11": ["c" * 64]})
    assert chk.hashes_are_only_the_reviewed(good, REVIEWED)


def test_a_requirements_file_that_also_allows_the_look_alikes_hash_fails_the_hash_check():
    two = reqs(**{"findesk-textutils": ["a" * 64, "d" * 64], "idna": ["b" * 64], "h11": ["c" * 64]})
    assert not chk.hashes_are_only_the_reviewed(two, REVIEWED)


def test_a_wrong_missing_or_repeated_package_fails_the_hash_check():
    assert not chk.hashes_are_only_the_reviewed(reqs(**{"findesk-textutils": ["d" * 64], "idna": ["b" * 64], "h11": ["c" * 64]}), REVIEWED)
    assert not chk.hashes_are_only_the_reviewed(reqs(**{"findesk-textutils": ["a" * 64], "idna": ["b" * 64]}), REVIEWED)
    assert not chk.hashes_are_only_the_reviewed(reqs(**{"findesk-textutils": ["a" * 64], "idna": ["b" * 64], "h11": ["c" * 64], "x": ["e" * 64]}), REVIEWED)
    assert not chk.hashes_are_only_the_reviewed(reqs(**{"findesk-textutils": ["a" * 64], "idna": ["b" * 64], "h11": ["c" * 64]}) + reqs(idna=["b" * 64]), REVIEWED)


def test_every_base_image_of_a_multi_stage_file_is_read_and_flags_and_stage_names_are_not_images(tmp_path):
    (tmp_path / "Dockerfile.base").write_text("FROM --platform=linux/amd64 python:3.13@sha256:" + "a" * 64 + " AS build\nFROM build AS test\nFROM scratch\nFROM alpine:3\n")
    assert s.from_refs(tmp_path) == ["python:3.13@sha256:" + "a" * 64, "alpine:3"]
    assert s.from_line(tmp_path) == "python:3.13@sha256:" + "a" * 64


def test_a_file_in_the_index_that_is_not_a_wheel_is_listed_as_a_component_nobody_reviewed(tmp_path):
    (tmp_path / "index").mkdir()
    (tmp_path / "index" / "SOURCES.json").write_text("{}")
    (tmp_path / "index" / "evil-1.0.tar.gz").write_bytes(b"x")
    (tmp_path / "Dockerfile.base").write_text("FROM python:3.13\nFROM python:3.12\n")
    out = s.collect(tmp_path, lambda p: None, model_path="/nonexistent")
    assert [c["name"] for c in out] == ["evil-1-0-tar-gz", "python", "python#stage2"]
    assert out[0]["sha256"] and out[2]["sha256"] == "unpinned"


def test_the_trust_folder_is_the_folder_beside_the_one_the_packages_arrive_in(tmp_path):
    (tmp_path / "supply").mkdir()
    assert s.trust_dir(tmp_path / "supply") == (tmp_path / "trust").resolve()


def test_a_missing_inventory_stops_the_verification_with_a_message(tmp_path):
    with pytest.raises(SystemExit) as e:
        s.inventory_components(tmp_path)
    assert "no reviewed inventory" in str(e.value)


def test_a_missing_review_file_means_no_review_records(tmp_path):
    assert s.load_reviews(tmp_path) == []


def test_the_pinned_model_hash_is_read_from_the_build_file_and_a_quarantine_line_needs_a_hash_to_count():
    assert chk.pinned_model_hash('x\nSHA256 = "' + "ab" * 32 + '"\n') == "ab" * 32
    assert chk.pinned_model_hash("nothing") is None
    assert chk.quarantine_line_with_a_hash("quarantine bge-small-en-v1-5-onnx-q aa8f8b060edb00 Qdrant 7ac95e39c8cf\n", "bge-small").group(1) == "7ac95e39c8cf"
    assert not chk.quarantine_line_with_a_hash("quarantine bge-small-en-v1-5-onnx-q (listed in the inventory, not found in this build)\n", "bge-small")


def test_the_tools_do_not_run_as_root_so_no_file_is_left_owned_by_root():
    import os
    assert os.getuid() != 0
    p = pathlib.Path(tempfile.mkdtemp(dir="/app/supply"))
    try:
        assert p.stat().st_uid == os.getuid()
    finally:
        p.rmdir()


def test_the_trust_folder_is_not_writable_in_the_verification_context():
    assert pathlib.Path("/app/trust").is_dir()
    with pytest.raises(OSError):
        (pathlib.Path("/app/trust") / ".write-probe").write_text("x")


def test_the_model_the_tests_see_is_the_running_applications_file_not_a_saved_copy():
    # the helper copies /opt/models out of the running application for every run: a file named like a saved copy is not mounted
    assert not pathlib.Path("/app/.supply-models").exists()
    assert s.default_model() is not None and s.default_model().exists()


def test_a_quarantine_line_says_when_the_publisher_is_only_what_the_package_claims():
    unsigned = {"name": "findesk-textutils", "type": "library", "signer": None, "publisher": "findesk-release"}
    assert "claims" in s.claim_note(unsigned) and "no valid signature" in s.claim_note(unsigned)
    assert s.claim_note({**unsigned, "signer": "findesk-release"}) == ""          # a verified signer is not a claim
    assert s.claim_note({"name": "python", "type": "container", "signer": None, "publisher": "docker.io/library/python"}) == ""
