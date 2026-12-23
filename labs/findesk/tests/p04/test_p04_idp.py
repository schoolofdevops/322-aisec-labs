"""The token issuer (navikt/mock-oauth2-server) and the helper that asks it for tokens. Needs the idp service: it runs for Projects 04 and 14."""
import jwt
import pytest

mcp_idp = pytest.importorskip("mcp_idp")      # present only on the p04 checkpoints

AUD = "http://localhost:8000/mcp"
JWKS = jwt.PyJWKClient(mcp_idp.IDP_URL + "/lab/jwks")


def verified(token, **kw):
    return jwt.decode(token, JWKS.get_signing_key_from_jwt(token).key, algorithms=["RS256"], **kw)


def test_token_carries_audience_scope_user_issuer_and_expiry_and_verifies_with_the_published_key():
    c = verified(mcp_idp.mint("http://localhost:9/svc-a", "tickets:read", "leena"), audience="http://localhost:9/svc-a")
    assert c["aud"] == "http://localhost:9/svc-a" and c["scope"] == "tickets:read" and c["sub"] == "leena" and c["exp"] > c["iat"]
    assert c["iss"] == mcp_idp.ISSUER


def test_token_for_another_audience_does_not_verify_for_this_one():
    with pytest.raises(jwt.InvalidAudienceError):
        verified(mcp_idp.mint("http://localhost:9/svc-a", "x", "leena"), audience="http://localhost:9/svc-b")


def test_the_issuer_can_be_asked_for_an_expired_token_for_the_checker():
    with pytest.raises(jwt.ExpiredSignatureError):
        verified(mcp_idp.mint(AUD, "x", "leena", check_expired="1"), audience=AUD)


def test_the_issuer_publishes_one_rs256_key_and_no_secret():
    keys = jwt.PyJWKClient(mcp_idp.IDP_URL + "/lab/jwks").get_signing_keys()
    assert [k.key_type for k in keys] == ["RSA"]
