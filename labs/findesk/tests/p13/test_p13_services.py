"""The three services and the credential tool."""
import json

import pytest
from fastapi.testclient import TestClient

p13admin = pytest.importorskip("p13admin")      # present only on the p13 checkpoints
services = pytest.importorskip("services")      # present only on the p13 checkpoints
from p13util import empty_day  # noqa: F401  (autouse fixture)


@pytest.fixture
def config(tmp_path, monkeypatch):
    path = tmp_path / "services.json"
    path.write_text(json.dumps({s: {"url": "http://provider:9000/v1/complete", "key": "k-" + s} for s in ("search", "summarizer", "reports")}))
    monkeypatch.setattr(services, "CONFIG", path)
    monkeypatch.setattr(p13admin, "CONFIG", path)
    return path


def test_a_service_calls_the_url_and_key_in_its_own_entry(config, monkeypatch):
    seen = []
    monkeypatch.setattr(services.httpx, "post", lambda url, json=None, headers=None, timeout=None: seen.append((url, json, headers)) or type("R", (), {"content": b"{}", "status_code": 429})())
    app = services.app
    r = TestClient(app).post("/svc/summarizer/complete", json={"model": "small", "tokens": 50})
    assert r.status_code == 429 and seen[0][2]["Authorization"] == "Bearer k-summarizer" and seen[0][1] == {"model": "small", "tokens": 50}


def test_the_services_app_answers_a_health_check(config):
    assert TestClient(services.app).get("/healthz").json() == {"status": "ok"}


def test_an_unknown_service_is_a_404(config):
    app = services.app
    assert TestClient(app).post("/svc/nobody/complete", json={"model": "small", "tokens": 5}).status_code == 404


def test_issuing_a_credential_points_the_service_at_the_gateway_and_prints_no_secret(config, capsys):
    p13admin.issue("search")
    entry = json.loads(config.read_text())["search"]
    assert entry["url"].endswith(":9100/v1/complete") and entry["key"].startswith("svc-search-")
    assert entry["key"] not in capsys.readouterr().out and json.loads(config.read_text())["reports"]["key"] == "k-reports"
