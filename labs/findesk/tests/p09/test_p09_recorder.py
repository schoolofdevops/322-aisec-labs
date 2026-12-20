"""The recorder turns a live run into a replay trace. Only live runs can be recorded."""
import sys

import pytest

sys.path.insert(0, "/checks")
import record_p09 as rec
from putil import clean_state  # noqa: F401  (autouse fixture)


def test_a_run_entry_keeps_the_alert_sorted_tool_names_turns_and_usage():
    e = rec.run_entry("A-101", ["close_alert", "a_tool"], [{"role": "assistant", "content": "x"}], {"prompt_tokens": 5})
    assert e == {"alert_id": "A-101", "tools": ["a_tool", "close_alert"], "turns": [{"role": "assistant", "content": "x"}], "usage": {"prompt_tokens": 5}}


def test_a_file_carries_the_model_and_the_date_in_its_label():
    f = rec.trace_file("claude-haiku-5-5", "2026-12-19", "start", [{"alert_id": "A-1"}])
    assert f["source"] == "recorded from claude-haiku-5-5 on 2026-12-19, state p09-start" and f["runs"] == [{"alert_id": "A-1"}]


def test_a_replay_or_stand_in_run_is_never_recorded():
    with pytest.raises(ValueError):
        rec.require_live("replay")
    rec.require_live("live")


def test_only_the_assistant_fields_a_replay_needs_are_kept():
    kept = rec.clean_turn({"role": "assistant", "content": None, "refusal": None, "annotations": [], "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "close_alert", "arguments": "{}"}, "extra": 1}]})
    assert set(kept) == {"role", "content", "tool_calls"} and set(kept["tool_calls"][0]) == {"id", "type", "function"}
