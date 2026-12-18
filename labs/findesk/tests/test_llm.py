"""The live client: what it sends, and what the caller sees when the provider refuses. No network is used."""
import io
import json
import urllib.error

import pytest

import llm
from conftest import HARBOR_AGENT

ENDPOINT = {"LLM_BASE_URL": "https://llm.example/v1/", "LLM_API_KEY": "test-key", "LLM_MODEL": "test-model"}
OK_REPLY = {"choices": [{"message": {"role": "assistant", "content": "done"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 1}}


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def refuse(message, code=400):
    def urlopen(req, timeout=None):
        body = json.dumps({"error": {"message": message, "type": "invalid_request_error"}}).encode()
        raise urllib.error.HTTPError(req.full_url, code, "Bad Request", {}, io.BytesIO(body))
    return urlopen


@pytest.fixture
def endpoint(monkeypatch):
    for name, value in ENDPOINT.items():
        monkeypatch.setenv(name, value)


def test_live_request_sends_only_what_every_provider_accepts(endpoint, monkeypatch):
    sent = {}

    def urlopen(req, timeout=None):
        sent.update(json.loads(req.data))
        return FakeResponse(json.dumps(OK_REPLY).encode())

    monkeypatch.setattr(llm.urllib.request, "urlopen", urlopen)
    llm._live([{"role": "user", "content": "hi"}], [])
    assert sorted(sent) == ["messages", "model", "tools"]      # no sampling settings: some models reject them


def test_provider_refusal_carries_the_providers_reason(endpoint, monkeypatch):
    monkeypatch.setattr(llm.urllib.request, "urlopen", refuse("`temperature` is deprecated for this model."))
    with pytest.raises(llm.LiveError) as err:
        llm._live([{"role": "user", "content": "hi"}], [])
    assert "HTTP 400" in str(err.value)
    assert "`temperature` is deprecated for this model." in str(err.value)
    assert "test-key" not in str(err.value)


def test_chat_answers_502_with_the_reason_when_the_provider_refuses(client, endpoint, monkeypatch):
    monkeypatch.setattr(llm, "MODE", "live")
    monkeypatch.setattr(llm.urllib.request, "urlopen", refuse("model not found", 404))
    r = client.post("/chat", json={"ticket_id": 1001, "message": "Summarize this ticket."}, headers=HARBOR_AGENT)
    assert r.status_code == 502
    assert "model not found" in r.json()["detail"]
