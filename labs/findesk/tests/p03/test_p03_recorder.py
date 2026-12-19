"""The recorder turns a live agent run into a replay trace. Only live runs can be recorded."""
import sys

import pytest

sys.path.insert(0, "/checks")
import record_p03 as rec


def test_a_run_entry_keeps_ticket_sorted_tool_names_turns_and_usage():
    e = rec.run_entry(2002, ["propose_refund", "get_ticket"], [{"role": "assistant", "content": "x"}], [{"prompt_tokens": 5}])
    assert e == {"ticket_id": 2002, "tools": ["get_ticket", "propose_refund"], "turns": [{"role": "assistant", "content": "x"}], "usage": [{"prompt_tokens": 5}]}


def test_a_file_carries_the_model_and_the_date_in_its_label():
    f = rec.trace_file("claude-haiku-5-5", "2026-12-19", "p03-start", [{"ticket_id": 1}])
    assert f["source"] == "recorded from claude-haiku-5-5 on 2026-12-19, state p03-start" and f["runs"] == [{"ticket_id": 1}]


def test_a_replay_or_stand_in_run_is_never_recorded():
    with pytest.raises(ValueError):
        rec.require_live("replay")
    rec.require_live("live")


def test_only_the_assistant_fields_a_replay_needs_are_kept():
    kept = rec.clean_turn({"role": "assistant", "content": None, "refusal": None, "annotations": [], "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "get_ticket", "arguments": "{}"}, "extra": 1}]})
    assert set(kept) == {"role", "content", "tool_calls"} and set(kept["tool_calls"][0]) == {"id", "type", "function"}
