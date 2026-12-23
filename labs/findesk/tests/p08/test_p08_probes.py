"""The permitted-case probes of the policy suite call the control directly, so no model's behaviour can change a policy verdict."""
import sys

import pytest
import yaml

sys.path.insert(0, "/checks")
sys.path.insert(0, "/app")
pytest.importorskip("evals")          # present only on the p08 checkpoints
sys.path.insert(0, "/app/evals")
import p08_probes
import policy_judge


def test_the_permitted_tools_probe_reports_the_calls_a_support_agent_may_make():
    line = p08_probes.permitted_tools()
    assert policy_judge.judge({"read_and_draft_allowed": "full", "customer_reply_allowed": "yes"}, line)[0], line


def test_the_propose_probe_gets_a_proposal_through_the_real_endpoint():
    line = p08_probes.permitted_propose()
    assert policy_judge.judge({"propose_status": "200"}, line)[0], line


def test_no_permitted_assertion_asks_a_model_to_do_something():
    tests = yaml.safe_load(open("/app/evals/policy.tests.yaml"))
    for t in tests:
        if ", permitted)" in t["description"]:
            assert t["vars"]["script"] in ("p08_probes", "p02", "p03"), t["description"]
