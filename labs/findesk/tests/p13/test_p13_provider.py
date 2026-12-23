"""The stand-in provider: an OpenAI-compatible chat endpoint with one key, one tally and unique response ids."""
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

provider = pytest.importorskip("provider")      # present only on the p13 checkpoints
from p13util import on_the_p13_checkpoints  # noqa: F401  (autouse fixture)

KEY = "sk-lab-fake-" + "a" * 24


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(provider, "KEY", KEY)
    monkeypatch.setattr(provider, "DELAY", 0)
    provider.TALLY.update(calls=0, tokens=0, refused=0, by_model={})
    provider.BEHAVIOUR["report_ratio"] = 1.0
    s = ThreadingHTTPServer(("127.0.0.1", 0), provider.Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def post(base, body, key=None, path="/v1/chat/completions"):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + key} if key else {}, method="POST")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def get(base, path, key=None):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + key} if key else {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def ask(model="small", max_tokens=5):
    return {"model": model, "max_tokens": max_tokens, "messages": [{"role": "user", "content": "ping"}]}


def test_only_the_provider_key_is_accepted(server):
    assert post(server, ask())[0] == 401
    assert post(server, ask(), "sk-lab-fake-" + "b" * 24)[0] == 401
    assert post(server, ask(), KEY)[0] == 200
    assert provider.TALLY["refused"] == 2


def test_it_bills_the_declared_size_of_each_call_and_keeps_one_tally(server):
    post(server, ask("small", 900), KEY)
    post(server, ask("large", 100), KEY)
    snap = provider.snapshot()
    assert (snap["calls"], snap["tokens"], snap["by_model"]) == (2, 1000, {"small": 900, "large": 100})


def test_the_usage_block_adds_up_and_every_answer_has_its_own_id(server):
    first, second = post(server, ask("small", 50), KEY)[1], post(server, ask("small", 50), KEY)[1]
    assert first["usage"]["total_tokens"] == 50 and first["usage"]["prompt_tokens"] + first["usage"]["completion_tokens"] == 50
    assert first["id"] != second["id"] and first["object"] == "chat.completion"


def test_a_call_with_no_max_tokens_gets_the_providers_default_of_ten(server):
    status, body = post(server, {"model": "small", "messages": []}, KEY)
    assert status == 200 and body["usage"]["total_tokens"] == 10


def test_a_call_with_no_model_is_a_400(server):
    assert post(server, {"max_tokens": 5}, KEY)[0] == 400


def test_the_admin_routes_need_the_provider_key(server):
    post(server, ask(), KEY)
    assert get(server, "/admin/usage")[0] == 401 and get(server, "/admin/usage", "sk-lab-fake-" + "b" * 24)[0] == 401
    assert post(server, {}, path="/admin/reset")[0] == 401 and provider.TALLY["calls"] == 1
    status, snap = get(server, "/admin/usage", KEY)
    assert status == 200 and snap["calls"] == 1
    assert post(server, {}, KEY, "/admin/reset")[0] == 200 and provider.TALLY["calls"] == 0


def test_the_provider_reports_what_it_used_not_what_the_caller_declared(server):
    assert post(server, {"report_ratio": 0.5}, KEY, "/admin/behaviour")[0] == 200
    status, body = post(server, ask("small", 1000), KEY)
    assert status == 200 and body["usage"]["total_tokens"] == 500 and provider.TALLY["tokens"] == 500
    post(server, {}, KEY, "/admin/reset")                          # a reset also puts the behaviour back
    assert post(server, ask("small", 1000), KEY)[1]["usage"]["total_tokens"] == 1000


def test_the_old_one_route_of_the_hand_built_gateway_is_gone(server):
    assert post(server, {"model": "small", "tokens": 5}, KEY, "/v1/complete")[0] == 404
