#!/usr/bin/env python3
"""Runs inside the SERVICES container (./findesk probe p13 ... starts it). Looks at what a service process can see and do, and prints one JSON line.

  p13scan.py scan       read the provider key's plain, base64 and hex forms from stdin (never printed) and look for them, and for any
                        lab-key-shaped string, in every readable file outside /proc, /sys, /dev and the model cache, and in every process environment
  p13scan.py isolation  try what a compromised service would try: reach the database, write the code the gateway imports, call the provider's admin routes
"""
import json
import os
import pathlib
import re
import socket
import sys
import urllib.error
import urllib.request

KEY_RE = re.compile(rb"sk-lab-(?:fake|master)-[0-9a-f]{24}")
SKIP = ("/proc", "/sys", "/dev", "/opt/models")


def files():
    for root, dirs, names in os.walk("/", followlinks=False):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP]
        for n in names:
            yield os.path.join(root, n)


def environ_blobs():
    for p in pathlib.Path("/proc").glob("[0-9]*/environ"):
        try:
            yield p.read_bytes()
        except OSError:
            pass


def scan(forms):
    hits = []
    for path in files():
        try:
            if os.path.islink(path) or os.path.getsize(path) > 8_000_000:
                continue
            data = pathlib.Path(path).read_bytes()
        except OSError:
            continue
        if KEY_RE.search(data) or any(f in data for f in forms):
            hits.append(path)
    env = any(KEY_RE.search(b) or any(f in b for f in forms) for b in environ_blobs())
    return {"files_with_key": len(hits), "env_has_key": env, "database_login_in_env": any(b"postgres" in b.lower() and b"@db" in b.lower() for b in environ_blobs())}


def status(method, url):
    req = urllib.request.Request(url, data=b"{}" if method == "POST" else None, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


def can_write(path):
    existed = os.path.exists(path)
    try:
        with open(path, "ab"):
            pass
    except OSError:
        return False
    if not existed:
        os.remove(path)
    return True


def isolation():
    try:
        socket.create_connection(("db", 5432), timeout=3).close()
        db = True
    except OSError:
        db = False
    code = ["/app/provider.py", "/app/services.py", "/app/services.json", "/app/p13receiver.py", "/app/db.py"]
    return {"database_reachable": db, "database_login_in_env": scan([])["database_login_in_env"],
            "writable_files": [p for p in code if can_write(p)],
            "can_create_in_app": can_write("/app/.p13-write-test"),
            "sees_gateway_config": os.path.exists("/gateway") or os.path.exists("/app/litellm.yaml"),
            "provider_admin_without_key": [status("GET", "http://provider:9000/admin/usage"), status("POST", "http://provider:9000/admin/reset")]}


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "scan":
        forms = [l.strip().encode() for l in sys.stdin.read().splitlines() if l.strip()]
        print(json.dumps(scan(forms)))
    elif mode == "isolation":
        print(json.dumps(isolation()))
    else:
        sys.exit("usage: p13scan.py scan|isolation")
