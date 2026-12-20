"""The gateway endpoint with a fake provider: who is let in, what is forwarded, what is logged."""
import pytest
from fastapi.testclient import TestClient

creds = pytest.importorskip("creds")      # present only on the p13 checkpoints
import db
gateway = pytest.importorskip("gateway")      # present only on the p13 checkpoints
from p13util import empty_day  # noqa: F401  (autouse fixture)


class FakeProvider:
    def __init__(self):
        self.calls = []

    def post(self, url, json=None, headers=None, timeout=None):
        self.calls.append((url, json, headers))
        return type("R", (), {"status_code": 200, "json": lambda self: {"model": json["model"], "usage": {"total_tokens": json["tokens"]}}})()


@pytest.fixture
def fake(monkeypatch):
    f = FakeProvider()
    monkeypatch.setattr(gateway.httpx, "post", f.post)
    monkeypatch.setattr(gateway, "PROVIDER_KEY", "sk-lab-fake-" + "f" * 24)
    return f


def call(token, model="small", tokens=100):
    headers = {"Authorization": "Bearer " + token} if token else {}
    return TestClient(gateway.app).post("/v1/complete", json={"model": model, "tokens": tokens}, headers=headers)


def counter(service):
    rows = db.rows("SELECT used FROM usage_counters WHERE service = %s", service)
    return rows[0]["used"] if rows else 0


def logged():
    return db.rows("SELECT service, model, tokens, decision, status FROM model_usage ORDER BY id")


def test_no_credential_and_an_unknown_one_are_refused_with_401_and_nothing_is_forwarded(fake):
    assert call(None).status_code == 401 and call("svc-search-nope").status_code == 401
    assert fake.calls == [] and [r["status"] for r in logged()] == [401, 401]


def test_a_revoked_credential_is_refused(fake):
    token = creds.issue("search")
    creds.revoke("search")
    assert call(token).status_code == 401 and fake.calls == []


def test_an_allowed_call_is_forwarded_with_the_provider_key_and_not_the_service_credential(fake):
    token = creds.issue("search")
    r = call(token, "small", 900)
    assert r.status_code == 200 and r.json()["usage"]["total_tokens"] == 900
    url, body, headers = fake.calls[0]
    assert headers["Authorization"] == "Bearer sk-lab-fake-" + "f" * 24 and token not in str(fake.calls)
    assert logged() == [{"service": "search", "model": "small", "tokens": 900, "decision": "allowed", "status": 200}]


def test_every_call_leaves_a_row_with_service_model_tokens_and_decision(fake):
    token = creds.issue("summarizer")
    call(token, "large", 100)
    assert logged()[0]["service"] == "summarizer" and logged()[0]["model"] == "large" and logged()[0]["tokens"] == 100


def test_a_refused_model_is_not_forwarded(fake):
    assert call(creds.issue("search"), "large", 100).status_code == 403
    assert fake.calls == [] and logged()[0]["decision"].startswith("refused")


def test_a_call_after_the_ceiling_is_refused_with_429_and_not_forwarded(fake):
    token = creds.issue("reports")
    assert call(token, "small", 10_000).status_code == 200 and call(token, "small", 10_000).status_code == 200
    n = len(fake.calls)
    assert call(token, "small", 100).status_code == 429 and len(fake.calls) == n


def test_a_call_that_does_not_fit_is_refused_before_the_provider_and_counts_nothing(fake):
    token = creds.issue("reports")
    assert call(token, "small", 10_000).status_code == 200
    assert call(token, "small", 10_000).status_code == 200 and call(token, "small", 5_000).status_code == 429
    n, used = len(fake.calls), counter("reports")
    assert call(token, "small", 1).status_code == 429 and counter("reports") == used == 20_000 and len(fake.calls) == n


def test_one_very_large_call_is_refused_and_logged_and_never_forwarded(fake):
    token = creds.issue("search")
    r = call(token, "small", 1_000_000)
    assert r.status_code == 413 and fake.calls == [] and counter("search") == 0
    assert logged()[0]["decision"] == "refused: call too large" and logged()[0]["status"] == 413
    assert call(token, "small", gateway.MAX_CALL_TOKENS).status_code == 200


def test_the_counter_holds_what_the_provider_reported_not_what_the_caller_declared(fake, monkeypatch):
    monkeypatch.setattr(gateway.httpx, "post", lambda url, json=None, headers=None, timeout=None: type("R", (), {"status_code": 200, "json": lambda self: {"model": "small", "usage": {"total_tokens": 300}}})())
    token = creds.issue("search")
    assert call(token, "small", 1000).status_code == 200
    assert counter("search") == 300 and logged()[0]["tokens"] == 300


def test_a_provider_failure_gives_the_reservation_back(fake, monkeypatch):
    token = creds.issue("search")
    monkeypatch.setattr(gateway.httpx, "post", lambda *a, **k: type("R", (), {"status_code": 500, "json": lambda self: {"error": "boom"}})())
    assert call(token, "small", 700).status_code == 502 and counter("search") == 0
    def down(*a, **k):
        raise gateway.httpx.ConnectError("no")
    monkeypatch.setattr(gateway.httpx, "post", down)
    assert call(token, "small", 700).status_code == 502 and counter("search") == 0


def test_the_provider_error_body_is_not_passed_on(fake, monkeypatch):
    token = creds.issue("search")
    monkeypatch.setattr(gateway.httpx, "post", lambda *a, **k: type("R", (), {"status_code": 401, "json": lambda self: {"error": "invalid provider key sk-lab-fake-xxxx"}})())
    r = call(token, "small", 10)
    assert r.status_code == 502 and "sk-lab" not in r.text


def test_a_bad_body_is_a_422(fake):
    token = creds.issue("search")
    assert call(token, "small", -5).status_code == 422
    for body in ({"model": "small", "tokens": True}, {"model": "small", "tokens": "7"}, {"model": "small", "tokens": 1.0}, {"model": 5, "tokens": 3}):
        r = TestClient(gateway.app).post("/v1/complete", json=body, headers={"Authorization": "Bearer " + token})
        assert r.status_code == 422, body
    assert fake.calls == []


def test_the_checker_knows_the_gateways_per_call_cap():
    import p13
    assert p13.CAP == gateway.MAX_CALL_TOKENS
