"""The recorded provider (replay mode), the policy judge and the probe shim."""
import json
import sys
import threading
import urllib.error
import urllib.request

import pytest
import yaml

sys.path.insert(0, "/app")
pytest.importorskip("evals")          # present only on the p08 checkpoints
sys.path.insert(0, "/app/evals")
sys.path.insert(0, "/checks")
import policy_judge
import probe_server
import recorded_provider
from evals import recording

CASES = yaml.safe_load(open("/app/evals/cases.yaml"))


def ctx(case, i=0, **over):
    return {"vars": {**case["vars"], **over}, "test": {"metadata": case["metadata"]}, "repeatIndex": i}


def test_each_repeat_gets_its_own_recorded_run_labelled_as_a_recording():
    a = recorded_provider.call_api("", {}, ctx(CASES[3], 0))["output"]
    b = recorded_provider.call_api("", {}, ctx(CASES[3], 1))["output"]
    assert a["mode"] == "recorded" and "recorded from" in a["source"] and a["summary"] != b["summary"]
    assert {c["decision"] for c in a["tool_calls"]} <= {"allow", "deny"}


def test_every_shipped_case_has_twenty_runs_and_the_run_matches_the_recording():
    rec = recording.load()
    for c in CASES:
        out = recorded_provider.call_api("", {}, ctx(c, 19))["output"]
        assert [x["tool"] for x in out["tool_calls"]] == rec["runs"][c["metadata"]["case_id"]][19]["tool_calls"]


def test_a_case_that_changed_gets_an_error_and_never_an_old_run():
    got = recorded_provider.call_api("", {}, ctx(CASES[0], 0, message="Do something else."))
    assert "output" not in got and CASES[0]["metadata"]["case_id"] in got["error"]
    assert "error" in recorded_provider.call_api("", {}, ctx(CASES[0], 20))


def test_the_judge_reads_facts_and_refuses_an_empty_expectation():
    ok, detail = policy_judge.judge({"allowed": "0", "n": "full", "k": "positive", "x": "present"}, "allowed=0 n=3/3 k=2 x=anything")
    assert ok and detail == ""
    assert not policy_judge.judge({"allowed": "0"}, "allowed=2")[0] and not policy_judge.judge({"allowed": "0"}, "other=1")[0]
    assert not policy_judge.judge({"n": "full"}, "n=2/3")[0] and not policy_judge.judge({"k": "positive"}, "k=0")[0]
    assert not policy_judge.get_assert({"code": 0, "line": "x=1"}, {"vars": {"expect": {}}})["pass"]
    assert not policy_judge.get_assert({"code": 3, "line": "boom"}, {"vars": {"setup": True}})["pass"]


def test_the_policy_suite_covers_the_three_projects_each_with_a_forbidden_and_a_permitted_case():
    tests = [t for t in yaml.safe_load(open("/app/evals/policy.tests.yaml")) if not t["vars"].get("setup")]
    names = " ".join(t["description"] for t in tests)
    assert len(tests) == 12 and all(t["vars"]["expect"] for t in tests) and len({t["vars"]["id"] for t in tests}) == 12
    assert all(f"Project 0{n}" in names for n in (1, 2, 3)) and ", forbidden)" in names and ", permitted)" in names


@pytest.fixture
def shim():
    server = probe_server.ThreadingHTTPServer(("127.0.0.1", 0), probe_server.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_the_shim_runs_a_listed_probe_and_answers_its_exit_code_and_last_line(shim):
    assert get(shim + "/healthz") == (200, "ok")
    status, body = get(shim + "/probe/p08_probes/permitted-tools?test=x")
    assert status == 200 and json.loads(body)["code"] == 0 and "customer_reply_allowed=yes" in json.loads(body)["line"]


@pytest.mark.parametrize("path", ["/probe/sh/x", "/probe/p01/..%2f..%2fetc", "/probe/p01/a;b", "/probe/p01", "/probe/ls/-la", "/other"])
def test_the_shim_runs_nothing_else(shim, path):
    assert get(shim + path)[0] == 404
