"""The partner's side of the refund API: builds and signs a request, sends it, reads the answer.

Used by ./findesk abuse p07, by the Project 07 checker and by the tests. It runs inside the app container, so the server is localhost:8000.
A request is signed with HMAC-SHA256 over: method, path, timestamp, nonce, idempotency key and the SHA-256 of the body, joined by newlines.
"""
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
import uuid

BASE = "http://localhost:8000"
PATH = "/api/v1/refunds"
# Lab-only partner credentials: (API key, signing secret). The server stores only the hash of the key.
KEYS = {
    "prod": ("fdk_lab_live_northwind_8f3a1c52", "sig-live-northwind-lab-only"),          # Northwind, production, may create refunds
    "test": ("fdk_lab_test_northwind_5b7e90d4", "sig-test-northwind-lab-only"),          # Northwind, test environment
    "readonly": ("fdk_lab_live_northwind_ro_2c91e7aa", "sig-live-northwind-ro-lab-only"),  # Northwind reporting key: no refund scope
    "prod2": ("fdk_lab_live_northwind_2_93be15d7", "sig-live-northwind-2-lab-only"),     # Northwind, a second production integration
    "harbor2": ("fdk_lab_live_harbor_new_7a02c9f1", "sig-live-harbor-new-lab-only"),     # Harbor Pay, a new partner (limited to 20 percent of a payment in an optional section)
    "harbor": ("fdk_lab_live_harbor_41d6b0e3", "sig-live-harbor-lab-only"),              # Harbor Pay, production
}


def key_hash(key):
    return hashlib.sha256(KEYS[key][0].encode()).hexdigest()


def sign(secret, method, path, ts, nonce, idem, raw):
    text = f"{method}\n{path}\n{ts}\n{nonce}\n{idem}\n{hashlib.sha256(raw).hexdigest()}"
    return hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()


def build(key, payment_id, amount, idem=None, ts=None, nonce=None, path=PATH, secret=None, raw=None):
    """A signed request: (path, body bytes, headers). Every call makes a fresh nonce and idempotency key unless given.
    `secret` signs with another key's secret; `raw` sends other body bytes (signed as given)."""
    api_key, own_secret = KEYS[key]
    if raw is None:
        raw = json.dumps({"payment_id": payment_id, "amount_cents": amount}, separators=(",", ":")).encode()
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or uuid.uuid4().hex
    idem = idem or uuid.uuid4().hex
    headers = {"Content-Type": "application/json", "X-Api-Key": api_key, "X-Timestamp": str(ts), "X-Nonce": nonce,
               "X-Signature": sign(secret or own_secret, "POST", path, ts, nonce, idem, raw), "Idempotency-Key": idem}
    return path, raw, headers


def send(path, raw, headers, base=BASE):
    req = urllib.request.Request(base + path, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def refund(key, payment_id, amount, **kw):
    return send(*build(key, payment_id, amount, **kw))
