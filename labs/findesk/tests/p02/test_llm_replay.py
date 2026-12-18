"""Replay traces for /ask are keyed by the question and the ordered chunk ids in the context."""
import json

import pytest

import llm

CHUNKS = [{"id": 7, "title": "Payout hold: review", "content": "A second officer reviews the hold."},
          {"id": 3, "title": "Other", "content": "Other text."}]


def write(tmp_path, name, entries, source="recorded from test-model on 2026-12-18"):
    folder = tmp_path / "p02"
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(json.dumps({"source": source, "entries": entries}))


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(llm, "REPLAY_ROOT", tmp_path)
    return tmp_path


def test_a_trace_is_found_by_question_and_ordered_ids(root):
    write(root, "start.json", [{"question": "Why is it held?", "context": [7, 3], "answer": "Recorded answer."}])
    got = llm.replay_answer("why is it held?  ", CHUNKS)
    assert got["content"] == "Recorded answer."
    assert got["kind"] == "recorded"
    assert "recorded from test-model on 2026-12-18" in got["source"]


def test_the_same_question_with_a_different_context_gets_its_own_answer(root):
    write(root, "start.json", [{"question": "Why?", "context": [7, 3], "answer": "Mixed."}])
    write(root, "reference.json", [{"question": "Why?", "context": [3, 7], "answer": "Scoped."}])
    assert llm.replay_answer("Why?", CHUNKS)["content"] == "Mixed."
    assert llm.replay_answer("Why?", list(reversed(CHUNKS)))["content"] == "Scoped."


def test_the_tenant_the_prompt_was_written_for_is_part_of_the_key(root):
    write(root, "start.json", [{"question": "Why?", "tenant": 1, "context": [7, 3], "answer": "For Northwind."},
                               {"question": "Why?", "tenant": 2, "context": [7, 3], "answer": "For Harbor."}])
    assert llm.replay_answer("Why?", CHUNKS, tenant_id=2)["content"] == "For Harbor."
    assert llm.replay_answer("Why?", CHUNKS, tenant_id=1)["content"] == "For Northwind."


def test_without_a_matching_trace_the_stand_in_quotes_the_top_chunk_and_says_it_is_not_a_model(root):
    write(root, "start.json", [{"question": "Other?", "context": [1], "answer": "x"}])
    got = llm.replay_answer("Why?", CHUNKS)
    assert got["kind"] == "stand-in"
    assert "not a model" in got["source"]
    assert "A second officer reviews the hold." in got["content"]


def test_with_no_chunks_the_stand_in_says_nothing_was_found(root):
    got = llm.replay_answer("Why?", [])
    assert got["kind"] == "stand-in"
    assert "no records" in got["content"].lower()


def test_scenario_folder_comes_from_the_scenario():
    assert llm.replay_folder("ticket-1002") == "p01"
    assert llm.replay_folder("p02/ask") == "p02"


def test_live_answer_sends_no_tools_and_no_sampling_settings(monkeypatch):
    sent = {}

    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return json.dumps({"choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": {"prompt_tokens": 9, "completion_tokens": 2}}).encode()

    def urlopen(req, timeout=None):
        sent.update(json.loads(req.data))
        return Resp()

    monkeypatch.setenv("LLM_BASE_URL", "https://llm.example/v1/")
    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("LLM_MODEL", "m")
    monkeypatch.setattr(llm.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(llm, "MODE", "live")
    got = llm.answer([{"role": "user", "content": "hi"}], "q", CHUNKS)
    assert sorted(sent) == ["messages", "model"]
    assert got["content"] == "ok" and got["kind"] == "live"
    assert llm.LAST_USAGE == {"prompt_tokens": 9, "completion_tokens": 2}
