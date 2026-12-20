import jwt
import pytest

mcp_issuer = pytest.importorskip("mcp_issuer")      # present only on the p04 checkpoints


def test_token_carries_audience_scope_user_and_expiry():
    c = jwt.decode(mcp_issuer.mint("svc-a", "tickets:read", "leena"), mcp_issuer.KEY, algorithms=["HS256"], audience="svc-a")
    assert c["aud"] == "svc-a" and c["scope"] == "tickets:read" and c["sub"] == "leena" and c["exp"] > c["iat"]


def test_token_for_another_audience_does_not_decode_for_this_one():
    with pytest.raises(jwt.InvalidAudienceError):
        jwt.decode(mcp_issuer.mint("svc-a", "x", "leena"), mcp_issuer.KEY, algorithms=["HS256"], audience="svc-b")


def test_expired_token_can_be_minted_for_the_checker():
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(mcp_issuer.mint("svc-a", "x", "leena", ttl=-60), mcp_issuer.KEY, algorithms=["HS256"], audience="svc-a")
