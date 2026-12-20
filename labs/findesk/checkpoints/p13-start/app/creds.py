"""Service credentials for the gateway. A service holds a token; the database holds only its hash."""
import hashlib
import secrets

import db


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def issue(service):
    """Make a new credential for one service and return the token (shown once, never stored)."""
    token = f"svc-{service}-{secrets.token_hex(12)}"
    db.run("INSERT INTO service_credentials (token_sha256, service) VALUES (%s, %s)", _hash(token), service)
    return token


def lookup(token):
    """The service a live credential belongs to, or None for an unknown or revoked one."""
    found = db.rows("SELECT service FROM service_credentials WHERE token_sha256 = %s AND revoked_at IS NULL", _hash(token or ""))
    return found[0]["service"] if found else None


def revoke(service):
    """Revoke every credential of one service. Returns how many were live."""
    return len(db.rows("UPDATE service_credentials SET revoked_at = now() WHERE service = %s AND revoked_at IS NULL RETURNING 1", service))


def revoke_token(token):
    db.run("UPDATE service_credentials SET revoked_at = now() WHERE token_sha256 = %s", _hash(token))
