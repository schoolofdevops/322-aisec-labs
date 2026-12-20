"""Service credentials: issued once, stored as a hash, revoked per service."""
import pytest
import hashlib

creds = pytest.importorskip("creds")      # present only on the p13 checkpoints
import db
from p13util import empty_day  # noqa: F401  (autouse fixture)


def test_a_credential_names_its_service_and_only_its_hash_is_stored():
    token = creds.issue("test-a")
    assert token.startswith("svc-test-a-") and creds.lookup(token) == "test-a"
    stored = db.rows("SELECT token_sha256 FROM service_credentials WHERE service = 'test-a'")[0]["token_sha256"]
    assert stored == hashlib.sha256(token.encode()).hexdigest() and token not in stored


def test_unknown_and_empty_credentials_find_no_service():
    assert creds.lookup("svc-test-a-nope") is None and creds.lookup("") is None and creds.lookup(None) is None


def test_revoking_one_service_leaves_the_others():
    a, b = creds.issue("test-a"), creds.issue("test-b")
    assert creds.revoke("test-a") == 1
    assert creds.lookup(a) is None and creds.lookup(b) == "test-b"


def test_a_new_credential_works_after_a_revoke_and_the_old_one_stays_dead():
    old = creds.issue("test-a")
    creds.revoke("test-a")
    new = creds.issue("test-a")
    assert creds.lookup(new) == "test-a" and creds.lookup(old) is None
