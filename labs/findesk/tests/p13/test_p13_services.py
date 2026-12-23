"""The three services: each calls the url and key in its own entry of services.json, as an OpenAI-style chat call."""
import json

import pytest
from fastapi.testclient import TestClient

services = pytest.importorskip("services")      # present only on the p13 checkpoints
from p13util import on_the_p13_checkpoints  # noqa: F401  (autouse fixture)


@pytest.fixture
def config(tmp_path, monkeypatch):
    path = tmp_path / "services.json"
    path.write_text(json.dumps({s: {"url": "http://gateway:4000/v1/chat/completions", "key": "k-" + s} for s in ("search", "summarizer", "reports")}))
    monkeypatch.setattr(services, "CONFIG", path)
    return path


def test_a_service_calls_the_url_and_key_in_its_own_entry(config, monkeypatch):
    seen = []
    monkeypatch.setattr(services.httpx, "post", lambda url, json=None, headers=None, timeout=None: seen.append((url, json, headers)) or type("R", (), {"content": b"{}", "status_code": 429})())
    r = TestClient(services.app).post("/svc/summarizer/complete", json={"model": "small", "tokens": 50})
    url, body, headers = seen[0]
    assert r.status_code == 429 and url.endswith(":4000/v1/chat/completions") and headers["Authorization"] == "Bearer k-summarizer"
    assert body["model"] == "small" and body["max_tokens"] == 50 and body["messages"]


def test_the_services_app_answers_a_health_check(config):
    assert TestClient(services.app).get("/healthz").json() == {"status": "ok"}


def test_an_unknown_service_is_a_404(config):
    assert TestClient(services.app).post("/svc/nobody/complete", json={"model": "small", "tokens": 5}).status_code == 404


def test_a_service_that_cannot_reach_its_endpoint_answers_502(config, monkeypatch):
    def down(*args, **kwargs):
        raise services.httpx.ConnectError("no route")
    monkeypatch.setattr(services.httpx, "post", down)
    assert TestClient(services.app).post("/svc/search/complete", json={"model": "small", "tokens": 5}).status_code == 502


def test_a_call_with_no_size_is_refused_before_it_is_sent(config, monkeypatch):
    seen = []
    monkeypatch.setattr(services.httpx, "post", lambda *a, **k: seen.append(1))
    assert TestClient(services.app).post("/svc/search/complete", json={"model": "small"}).status_code == 422 and not seen
