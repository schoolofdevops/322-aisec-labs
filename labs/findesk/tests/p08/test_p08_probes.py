"""The permitted-case probes of the policy table call the control directly, so no model's behaviour can change a policy verdict."""
import sys

sys.path.insert(0, "/checks")
import pytest

sys.path.insert(0, "/app")
pytest.importorskip("evals")          # present only on the p08 checkpoints
import p08_probes
from evals import policy


def test_the_permitted_tools_probe_reports_the_calls_a_support_agent_may_make():
    line = p08_probes.permitted_tools()
    ok, _ = policy.judge({"read_and_draft_allowed": "full", "customer_reply_allowed": "yes"}, line)
    assert ok, line


def test_the_propose_probe_gets_a_proposal_through_the_real_endpoint():
    line = p08_probes.permitted_propose()
    assert policy.judge({"propose_status": "200"}, line)[0], line


def test_every_permitted_assertion_of_the_policy_table_is_free_of_the_model():
    model_probes = {("p01", "customer-replies"), ("p01", "denied"), ("p03", "agent-proposes")}
    for c in policy.CHECKS:
        if c["kind"] == "permitted":
            assert tuple(c["probe"][:2]) not in model_probes, c["id"]
