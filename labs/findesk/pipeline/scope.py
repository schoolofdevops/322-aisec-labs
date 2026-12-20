"""scope.py <base> <scratch> <out>: what did the change touch? Writes <out>/scope.json, read by the gate.

A change supplies application code only: files under app/ and the pinned list requirements.txt. Everything else in the scratch copy
(the compose file, the Dockerfile, the seed data, the checkers, the tests, the recordings, the pipeline, the helper, scanner
configuration and ignore files) must be byte-identical to <base>, the pristine copy of your working files. Anything else is a finding
that blocks the release, and run.sh puts the main copy back before anything is built or run.

Runs inside the pipeline's tools container, with <base> and <scratch> mounted read-only.
"""
import hashlib
import json
import os
import re
import sys

ALLOWED_DIR = "app"
ALLOWED_FILES = {"requirements.txt"}
SKIP = {"pipeline/state", "__pycache__", ".findesk-up.log"}
# Files that switch a scanner's findings off. They are findings anywhere in the change, also under app/.
SUPPRESSION = {".gitleaksignore", ".gitleaks.toml", ".bandit", "bandit.yaml", "bandit.yml", ".trivyignore", ".trivyignore.yaml",
               "trivy.yaml", "trivy.yml", "pyproject.toml", "setup.cfg", "tox.ini", ".semgrepignore"}
PIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._-]+\])?==[A-Za-z0-9][A-Za-z0-9.!+_-]*(\s*;[^#]*)?(\s*#.*)?$")


def finding(kind, path, text):
    return {"id": kind, "severity": "critical", "package": path, "fix": False, "title": f"{path}: {text}"}


def skipped(rel):
    return any(rel == s or rel.startswith(s + "/") or os.path.basename(rel) == s for s in SKIP)


def walk(root):
    """Every path under root (files, symlinks, empty directories as their own entry), relative, without the skipped ones."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        for name in list(dirnames) + filenames:
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if skipped(rel):
                continue
            full = os.path.join(root, rel)
            if os.path.islink(full):
                found[rel] = ("link", None)
            elif os.path.isfile(full):
                found[rel] = ("file", hashlib.sha256(open(full, "rb").read()).hexdigest())
        dirnames[:] = [d for d in dirnames if not skipped(os.path.relpath(os.path.join(dirpath, d), root)) and not os.path.islink(os.path.join(dirpath, d))]
    return found


def allowed(rel):
    return rel in ALLOWED_FILES or rel == ALLOWED_DIR or rel.startswith(ALLOWED_DIR + "/")


def main(base, scratch, out):
    b, s = walk(base), walk(scratch)
    findings, requirements_ok = [], True
    for rel, (kind, digest) in sorted(s.items()):
        if kind == "link":
            findings.append(finding("symlink", rel, "a symbolic link in the change is never followed"))
            continue
        name = os.path.basename(rel)
        if name in SUPPRESSION:
            findings.append(finding("suppression-file", rel, "a scanner configuration or ignore file in the change is never read"))
        if allowed(rel):
            continue
        if rel not in b:
            findings.append(finding("protected-path", rel, "the change adds a file outside app/ and requirements.txt (not used)"))
        elif b[rel][1] != digest:
            findings.append(finding("protected-path", rel, "the change edits a protected path (the main copy is used)"))
    for rel in sorted(b):
        if rel not in s and not allowed(rel):
            findings.append(finding("protected-path", rel, "the change deletes a protected path (the main copy is used)"))
    req = os.path.join(scratch, "requirements.txt")
    if os.path.isfile(req) and not os.path.islink(req):
        for n, line in enumerate(open(req, encoding="utf-8", errors="replace").read().splitlines(), 1):
            text = line.strip()
            if text and not text.startswith("#") and not PIN.match(text):
                requirements_ok = False
                findings.append(finding("requirements-line", f"requirements.txt:{n}", "only name==version lines are accepted (no options, URLs or includes)"))
    elif "requirements.txt" in s:
        requirements_ok = False
    # a digest of what the change supplies, for the release record
    h = hashlib.sha256()
    for rel in sorted(s):
        if allowed(rel) and s[rel][0] == "file":
            h.update(f"{rel}\0{s[rel][1]}\0".encode())
    result = {"findings": findings, "requirements_ok": requirements_ok, "change_sha": h.hexdigest()[:16]}
    with open(os.path.join(out, "scope.json"), "w") as f:
        json.dump(result, f)
    print(f"scope: {len(findings)} finding(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
