"""Security review of Project 04: the decision about a token is made on the token the server authenticated, in the tool call path."""
import asyncio
import os
import subprocess
import sys
import time

import jwt
import pytest

import db
pytest.importorskip("mcp_issuer")                 # present only on the p04 checkpoints
import mcp_issuer
import mcp_remote
from p04util import AUD, token, new_payment, mcp  # noqa: F401  (mcp is a fixture)
from p04rpc import call, request


def n(sql, *params):
    return db.rows(sql, *params)[0]["n"]


def allowed():
    return n("SELECT count(*) AS n FROM mcp_audit WHERE decision = 'allow'")


def refused():
    return n("SELECT count(*) AS n FROM mcp_audit WHERE decision = 'refuse'")


def proposals(payment_id):
    return n("SELECT count(*) AS n FROM proposals WHERE payment_id = %s", payment_id)


SPELLINGS = {
    "lowercase scheme": lambda t: [f"bearer {t}"],
    "uppercase scheme": lambda t: [f"BEARER {t}"],
    "valid header then a junk header": lambda t: [f"Bearer {t}", "Bearer junk"],
    "junk header then the valid header": lambda t: ["Bearer junk", f"Bearer {t}"],
    "the same valid header twice": lambda t: [f"Bearer {t}", f"Bearer {t}"],
    "two spaces after the scheme": lambda t: [f"Bearer  {t}"],
    "another scheme": lambda t: [f"Basic {t}"],
    "no scheme": lambda t: [t],
}


@pytest.mark.parametrize("spelling", sorted(SPELLINGS))
def test_a_read_only_token_cannot_propose_however_the_header_is_written(mcp, spelling):
    pay = new_payment(tenant=1)
    ok_before, no_before = allowed(), refused()
    status, _ = call(mcp.post, None, "propose_refund", authorization=SPELLINGS[spelling](token(scope="tickets:read")),
                     payment_id=pay["id"], recipient=pay["recipient_account"], amount=1234)
    assert status in (401, 403)
    assert proposals(pay["id"]) == 0
    assert allowed() == ok_before and refused() > no_before


def test_the_scheme_is_matched_without_regard_to_case_as_the_rfc_says(mcp):
    status, body = call(mcp.post, None, "get_ticket", authorization=[f"bearer {token()}"], ticket_id=2002)
    assert status == 200 and not body["result"].get("isError")


def test_a_tool_that_is_not_in_the_scope_table_is_refused_even_if_it_is_registered(mcp):
    @mcp_remote.mcp.tool()
    def export_probe() -> str:
        """A tool that nobody gave a scope."""
        return "ran"

    try:
        before = allowed()
        status, body = call(mcp.post, token(), "export_probe")
        assert status == 403
        assert "ran" not in str(body) and allowed() == before
    finally:
        mcp_remote.mcp.remove_tool("export_probe")


def test_a_tool_name_the_server_does_not_have_is_refused_the_same_way(mcp):
    ok_before, no_before = allowed(), refused()
    assert call(mcp.post, token(), "export_tickets")[0] == 403
    assert allowed() == ok_before and refused() == no_before + 1


def claims(**changes):
    now = int(time.time())
    c = {"iss": mcp_issuer.ISSUER, "sub": "leena", "scope": "tickets:read refunds:propose", "iat": now, "exp": now + 900, "aud": AUD}
    c.update(changes)
    return {k: v for k, v in c.items() if v is not None}


@pytest.mark.parametrize("name,change", [
    ("no exp", {"exp": None}), ("exp is text", {"exp": "tomorrow"}), ("no iss", {"iss": None}),
    ("another iss", {"iss": "https://evil.example"}), ("aud list with another service", {"aud": ["https://reporting.findesk.example", AUD]}),
    ("aud list, this server first", {"aud": [AUD, "https://reporting.findesk.example"]}), ("aud list of this server only", {"aud": [AUD]}),
])
def test_a_token_missing_a_required_claim_or_with_a_list_audience_is_401(mcp, name, change):
    t = jwt.encode(claims(**change), mcp_issuer.KEY, algorithm="HS256")
    ok_before = allowed()
    assert call(mcp.post, t, "get_ticket", ticket_id=2002)[0] == 401
    assert request(mcp.post, t, "tools/list")[0] == 401
    assert allowed() == ok_before


def test_a_token_with_alg_none_or_another_algorithm_is_401(mcp):
    assert call(mcp.post, jwt.encode(claims(), None, algorithm="none"), "get_ticket", ticket_id=2002)[0] == 401
    assert call(mcp.post, jwt.encode(claims(), mcp_issuer.KEY, algorithm="HS512"), "get_ticket", ticket_id=2002)[0] == 401


def test_the_tool_path_refuses_on_its_own_when_nothing_in_front_of_it_does(monkeypatch):
    """The decision does not depend on the HTTP layer: the SDK's middleware around each tool call repeats it on the verified token."""
    from mcp.server.auth.provider import AccessToken
    from mcp_types import CallToolRequestParams
    read_only = AccessToken(token="x", client_id="leena", scopes=["tickets:read"], subject="leena", claims={"sub": "leena", "scope": "tickets:read"})
    reached = []

    async def call_next(ctx, params):
        reached.append(params.name)

    for found in (read_only, None):
        monkeypatch.setattr(mcp_remote, "get_access_token", lambda found=found: found)
        before = refused()
        result = asyncio.run(mcp_remote.ScopeGuard().on_call_tool(None, CallToolRequestParams(name="propose_refund", arguments={}), call_next))
        assert result.is_error and reached == [] and refused() == before + 1
    monkeypatch.setattr(mcp_remote, "get_access_token", lambda: AccessToken(token="x", client_id="leena", scopes=["a"], subject="leena",
                                                                           claims={"sub": "leena", "scope": "tickets:read"}))
    asyncio.run(mcp_remote.ScopeGuard().on_call_tool(None, CallToolRequestParams(name="get_ticket", arguments={}), call_next))
    assert reached == ["get_ticket"]


def test_a_batch_body_is_a_client_error_and_runs_nothing(mcp):
    import json
    ok_before = allowed()
    body = json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_ticket", "arguments": {"ticket_id": 2002}}}])
    r = mcp.post("/mcp", headers={"Authorization": "Bearer " + token(), "Content-Type": "application/json",
                                  "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28"}, content=body)
    assert 400 <= r.status_code < 500 and allowed() == ok_before


def run_without_key(module):
    env = {k: v for k, v in os.environ.items() if k != "MCP_TOKEN_KEY"}
    return subprocess.run([sys.executable, "-c", f"import {module}"], env=env, cwd="/app", capture_output=True, text=True)


@pytest.mark.parametrize("module", ["mcp_remote", "mcp_issuer"])
def test_without_a_signing_key_the_module_refuses_to_start(module):
    r = run_without_key(module)
    assert r.returncode != 0 and "MCP_TOKEN_KEY" in r.stderr


def test_the_source_holds_no_fallback_signing_key():
    for module in (mcp_remote, mcp_issuer):
        assert "lab-only-signing-key" not in open(module.__file__).read()
    assert len(mcp_issuer.KEY) >= 32 and mcp_issuer.KEY == mcp_remote.KEY
