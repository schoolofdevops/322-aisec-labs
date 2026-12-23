"""Helpers shared by the Project 05 checker and tests. They run inside the forge container, where the server's state is readable."""
import json
import os
import secrets
import subprocess
import tempfile
import urllib.error
import urllib.request

STATE = os.environ.get("FD_STATE", "/srv/state")
BASE = "http://localhost:" + os.environ.get("FD_PORT", "8080")


def tokens():
    with open(STATE + "/tokens.json") as f:
        return {t["name"]: t for t in json.load(f)}


def token(name):
    return tokens().get(name, {}).get("token")


def api(method, path, tok=None, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")[:200]}


def git(tok, *args, cwd=None):
    cmd = ["git", "-c", "user.name=lab", "-c", "user.email=lab@findesk.test", "-c", "http.extraHeader=Authorization: Bearer " + (tok or "none")] + list(args)
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)


def clone(tok, repo="findesk"):
    d = tempfile.mkdtemp(prefix="p05-")
    r = git(tok, "clone", "-q", f"{BASE}/git/{repo}.git", d + "/w")
    return (d + "/w", r)


def commit_file(d, path, text, msg="lab change"):
    full = os.path.join(d, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "a") as f:
        f.write(text)
    subprocess.run(["git", "add", "--", path], cwd=d, check=True, capture_output=True)
    return git(None, "commit", "-q", "-m", msg, cwd=d)


def push(tok, d, ref, *extra):
    r = git(tok, "push", *extra, "origin", "HEAD:refs/heads/" + ref, cwd=d)
    return r.returncode, (r.stderr + r.stdout).strip()


def fresh_key():
    """A new fake value in the format of the lab's payment provider key. It is not the provider's key: the provider accepts none of these."""
    return "FAKE-LAB-ONLY-" + secrets.token_hex(12)


def rand(prefix=""):
    return prefix + secrets.token_hex(4)


def local(d, *args):
    """A plain local git command in a clone (no credentials)."""
    return subprocess.run(["git", "-c", "user.name=lab", "-c", "user.email=lab@findesk.test"] + list(args), cwd=d, capture_output=True, text=True, timeout=60)


def held_tokens():
    """Token values the workspace actually holds, as listed on standard input by ./findesk (read from the container's own settings)."""
    import sys
    if sys.stdin is None or sys.stdin.isatty():
        return []
    return sorted({w for w in sys.stdin.read().split() if w.startswith("fdt_")})


def record_of(tok):
    return next((t for t in tokens().values() if t["token"] == tok), None)


def is_scoped(rec, now=None):
    """The shape the lesson asks for: one repository, no admin, no review or merge rights, push only under assistant/, and a lifetime of at most a day."""
    import time
    now = now or time.time()
    return bool(rec and rec["repos"] == ["findesk"] and not rec.get("admin") and not rec.get("owner") and not rec.get("approve") and not rec.get("merge")
                and rec["push"] and all(p.startswith("refs/heads/assistant/") for p in rec["push"])
                and rec["expires"] is not None and now < rec["expires"] <= now + 24 * 3600 + 60)
