"""The webhook receiver: stores and prints each alert, lists them, clears them."""
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

receiver = pytest.importorskip("p13receiver")      # present only on the p13 checkpoints
from p13util import on_the_p13_checkpoints  # noqa: F401  (autouse fixture)


@pytest.fixture
def server():
    receiver.EVENTS.clear()
    s = ThreadingHTTPServer(("127.0.0.1", 0), receiver.Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def call(base, path, body=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def test_an_alert_is_stored_printed_as_one_json_line_and_listed(server, capsys):
    call(server, "/alert", {"event": "soft_budget_crossed", "key_alias": "summarizer", "spend": 24000.0})
    call(server, "/alert", {"event": "budget_crossed", "key_alias": "summarizer", "spend": 30000.0})
    printed = capsys.readouterr().out.strip().splitlines()
    assert [json.loads(line)["event"] for line in printed] == ["soft_budget_crossed", "budget_crossed"]
    assert [e["event"] for e in call(server, "/events")] == ["soft_budget_crossed", "budget_crossed"]


def test_clear_empties_the_list(server):
    call(server, "/alert", {"event": "x"})
    call(server, "/clear", {})
    assert call(server, "/events") == []


def test_a_body_that_is_not_json_is_kept_as_text(server):
    req = urllib.request.Request(server + "/alert", data=b"not json", method="POST")
    urllib.request.urlopen(req).read()
    events = call(server, "/events")
    assert len(events) == 1 and events[0]["raw"] == "not json"


def test_each_alert_carries_the_time_the_receiver_got_it(server):
    call(server, "/alert", {"event": "x"})
    assert len(call(server, "/events")[0]["received_at"]) == 8
