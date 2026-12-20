"""A rare failure of the Project 10 checker can be traced: the run records its seed and its random containments, and a probe that reads a run in which
a phase could not run says which one and gives the seed. A clean run prints exactly what it printed before."""
import json
import random
import sys

sys.path.insert(0, "/checks")
import p10 as chk
from p10util import clean_state  # noqa: F401  (autouse fixture)


def test_a_seed_can_be_given_and_then_the_random_containments_replay():
    assert chk.new_seed({"P10_SEED": "4242"}) == 4242
    assert isinstance(chk.new_seed({}), int)
    assert chk.random_steps(random.Random(4242)) == chk.random_steps(random.Random(4242))


def test_the_notes_of_a_run_name_the_seed_and_the_random_containments():
    f = {"seed": 77, "scenarios": [{"name": "full", "steps": [["revoke_token", "svc-export"]]}, {"name": "random0", "steps": [["disable_tool", "export"], ["set_read_only", "assistant"]]}]}
    note = chk.run_notes(f)
    assert "seed=77" in note and "P10_SEED=77" in note and "random0: disable_tool export, set_read_only assistant" in note and "full" not in note


def write_cache(tmp_path, monkeypatch, f):
    path = tmp_path / "runs.json"
    path.write_text(json.dumps(f))
    monkeypatch.setattr(chk, "CACHE", path)


def test_a_probe_that_reads_a_run_with_a_phase_that_could_not_run_says_which_and_gives_the_seed(tmp_path, monkeypatch, capsys):
    write_cache(tmp_path, monkeypatch, {"seed": 99, "errors": ["recovery: TimeoutError: the app did not answer"], "timeline": {"draft_status": 200, "entries": 3}})
    chk.probe("draft")
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "draft_status=200 entries_from_the_draft=3"
    assert any("seed=99" in l and "recovery: TimeoutError" in l for l in lines[1:])


def test_a_probe_that_reads_a_clean_run_prints_the_one_line_it_always_printed(tmp_path, monkeypatch, capsys):
    write_cache(tmp_path, monkeypatch, {"seed": 99, "timeline": {"draft_status": 200, "entries": 3}})
    chk.probe("draft")
    assert capsys.readouterr().out.splitlines() == ["draft_status=200 entries_from_the_draft=3"]
