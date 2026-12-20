"""The stand-in provider: one key, one tally."""
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

provider = pytest.importorskip("provider")      # present only on the p13 checkpoints
from p13util import empty_day  # noqa: F401  (autouse fixture)

KEY = "sk-lab-fake-" + "a" * 24


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(provider, "KEY", KEY)
    provider.TALLY.update(calls=0, tokens=0, refused=0, by_model={})
    s = ThreadingHTTPServer(("127.0.0.1", 0), provider.Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def post(base, body, key=None, path="/v1/complete"):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + key} if key else {}, method="POST")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_only_the_provider_key_is_accepted(server):
    assert post(server, {"model": "small", "tokens": 5})[0] == 401
    assert post(server, {"model": "small", "tokens": 5}, "sk-lab-fake-" + "b" * 24)[0] == 401
    assert post(server, {"model": "small", "tokens": 5}, KEY)[0] == 200


def test_it_bills_the_tokens_of_each_call_and_keeps_one_tally(server):
    post(server, {"model": "small", "tokens": 900}, KEY)
    post(server, {"model": "large", "tokens": 100}, KEY)
    snap = provider.snapshot()
    assert (snap["calls"], snap["tokens"], snap["by_model"]) == (2, 1000, {"small": 900, "large": 100}) and "key_hint" not in snap


def test_a_call_with_no_size_is_a_400(server):
    assert post(server, {"model": "small"}, KEY)[0] == 400


def get(base, path, key=None):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + key} if key else {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_the_admin_routes_need_the_provider_key(server):
    post(server, {"model": "small", "tokens": 5}, KEY)
    assert get(server, "/admin/usage")[0] == 401 and get(server, "/admin/usage", "sk-lab-fake-" + "b" * 24)[0] == 401
    assert post(server, {}, path="/admin/reset")[0] == 401 and provider.TALLY["calls"] == 1
    status, snap = get(server, "/admin/usage", KEY)
    assert status == 200 and snap["calls"] == 1 and "key_hint" not in snap
    assert post(server, {}, KEY, "/admin/reset")[0] == 200 and provider.TALLY["calls"] == 0


def test_the_provider_bills_and_reports_what_it_used_not_what_the_caller_asked_for(server):
    assert post(server, {"report_ratio": 0.5}, KEY, "/admin/behaviour")[0] == 200
    status, body = post(server, {"model": "small", "tokens": 1000}, KEY)
    assert status == 200 and body["usage"]["total_tokens"] == 500 and provider.TALLY["tokens"] == 500
    post(server, {}, KEY, "/admin/reset")                          # a reset also puts the behaviour back
    assert post(server, {"model": "small", "tokens": 1000}, KEY)[1]["usage"]["total_tokens"] == 1000
