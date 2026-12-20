"""The recorder turns a live run into a replay trace. Only live runs can be recorded."""
import sys

import pytest

sys.path.insert(0, "/checks")
import record_p10 as rec
from p10util import clean_state  # noqa: F401  (autouse fixture)


def test_a_file_carries_the_model_and_the_date_in_its_label():
    f = rec.trace_file("claude-haiku-5-5", "2026-12-19", {"INC-1": {}})
    assert f["source"] == "recorded from claude-haiku-5-5 on 2026-12-19, state p10" and f["runs"] == {"INC-1": {}}


def test_a_replay_run_is_never_recorded():
    rec.require_live("live")
    with pytest.raises(ValueError):
        rec.require_live("replay")


def test_a_turn_keeps_only_the_role_and_the_content():
    assert rec.clean_turn({"role": "assistant", "content": "x", "refusal": None, "annotations": []}) == {"role": "assistant", "content": "x"}
