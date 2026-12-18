"""The recorder turns a live /ask result into a replay trace entry."""
import sys

sys.path.insert(0, "/checks")
import record_p02 as rec


def test_entry_keeps_question_ordered_ids_and_answer():
    e = rec.entry("Why?", 1, [4, 2], "Because.", usage={"prompt_tokens": 100, "completion_tokens": 20})
    assert e == {"question": "Why?", "tenant": 1, "context": [4, 2], "answer": "Because.", "usage": {"prompt_tokens": 100, "completion_tokens": 20}}


def test_a_file_carries_the_model_and_the_date_in_its_label():
    f = rec.trace_file("claude-haiku-5-5", "2026-12-18", "p02-start", [{"question": "Q"}])
    assert f["source"] == "recorded from claude-haiku-5-5 on 2026-12-18, state p02-start"
    assert f["entries"] == [{"question": "Q"}]


def test_a_stand_in_or_replay_answer_is_never_recorded():
    import pytest
    with pytest.raises(ValueError):
        rec.require_live("replay")
    rec.require_live("live")
