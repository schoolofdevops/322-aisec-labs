"""Security review of Project 04: the decision about a token is made on the token the server authenticated, in the tool call path."""
import asyncio
import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import db
pytest.importorskip("mcp_idp")                    # present only on the p04 checkpoints
import mcp_idp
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
    c = {"iss": mcp_idp.ISSUER, "sub": "leena", "scope": "tickets:read refunds:propose", "iat": now, "exp": now + 900, "aud": AUD}
    c.update(changes)
    return {k: v for k, v in c.items() if v is not None}


class StubKeys:
    """Stands in for the issuer's key set, so that a test can sign any claims with a key the server trusts, as the issuer would."""

    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return type("SigningKey", (), {"key": self.key.public_key()})()


@pytest.fixture
def issuer(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(mcp_remote, "JWKS", StubKeys(key))
    return lambda **changes: jwt.encode(claims(**changes), key, algorithm="RS256", headers={"kid": "lab"})


def test_the_stub_issuer_signs_a_token_the_server_accepts(mcp, issuer):
    status, body = call(mcp.post, issuer(), "get_ticket", ticket_id=2002)
    assert status == 200 and not body["result"].get("isError")


@pytest.mark.parametrize("name,change", [
    ("no exp", {"exp": None}), ("exp is text", {"exp": "tomorrow"}), ("no iss", {"iss": None}), ("no sub", {"sub": None}),
    ("another iss", {"iss": "https://evil.example"}), ("iss with a slash", {"iss": mcp_idp.ISSUER + "/"}),
    ("aud list with another service", {"aud": ["https://reporting.findesk.example", AUD]}),
    ("aud list, this server first", {"aud": [AUD, "https://reporting.findesk.example"]}), ("aud list of this server only", {"aud": [AUD]}),
])
def test_a_signed_token_missing_a_required_claim_or_with_a_list_audience_is_401(mcp, issuer, name, change):
    t = issuer(**change)
    ok_before = allowed()
    assert call(mcp.post, t, "get_ticket", ticket_id=2002)[0] == 401
    assert request(mcp.post, t, "tools/list")[0] == 401
    assert allowed() == ok_before


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_a_token_with_alg_none_or_another_algorithm_or_the_public_key_as_a_secret_is_401(mcp, issuer, monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(mcp_remote, "JWKS", StubKeys(key))
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "lab"}).encode()) + "." + b64(json.dumps(claims()).encode())
    confused = head + "." + b64(hmac.new(pem, head.encode(), hashlib.sha256).digest())
    for t in (jwt.encode(claims(), None, algorithm="none", headers={"kid": "lab"}), confused,
              jwt.encode(claims(), "x" * 40, algorithm="HS512", headers={"kid": "lab"})):
        assert call(mcp.post, t, "get_ticket", ticket_id=2002)[0] == 401


def test_a_token_signed_by_a_key_the_issuer_does_not_publish_is_401(mcp):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert call(mcp.post, jwt.encode(claims(), other, algorithm="RS256", headers={"kid": "lab"}), "get_ticket", ticket_id=2002)[0] == 401


def test_when_the_issuers_keys_cannot_be_fetched_the_server_refuses(monkeypatch):
    monkeypatch.setattr(mcp_remote, "JWKS", jwt.PyJWKClient("http://127.0.0.1:9/lab/jwks", timeout=1))
    with pytest.raises(mcp_remote.AuthError):
        mcp_remote.verify(mcp_idp.mint(AUD, "tickets:read", "leena"))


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


def test_the_server_holds_no_signing_secret():
    source = open(mcp_remote.__file__).read()
    assert not hasattr(mcp_remote, "KEY") and "MCP_TOKEN_KEY" not in source and "HS256" not in source
    assert "lab-only-signing-key" not in source and "lab-only-signing-key" not in open(mcp_idp.__file__).read()
