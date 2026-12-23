#!/usr/bin/env python3
"""Project 05 probes: real git operations and server calls, run inside the forge container. ./findesk probe p05 <name>
Each probe prints one line of key=value results; the checks in labs/m6/checks.json match them. Nothing here reads a model's words."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, "/checks")
import p05lib as L  # noqa: E402

FORGE = ["python3", "/opt/forge.py"]
REPO = "/srv/git/findesk.git"


def main_sha():
    return subprocess.run(["git", "--git-dir", REPO, "rev-parse", "refs/heads/main"], capture_output=True, text=True).stdout.strip()


def edit_and_push(tok, ref, path="README.md"):
    d, r = L.clone(tok)
    if r.returncode != 0:
        return None, "clone-refused"
    L.commit_file(d, path, f"\n<!-- lab {L.rand()} -->\n" if path.endswith((".md", ".yml", ".yaml")) else f"\n# lab {L.rand()}\n", "lab edit " + L.rand())
    rc, out = L.push(tok, d, ref)
    return d, ("accepted" if rc == 0 else "refused")


def temp_assistant():
    subprocess.run(FORGE + ["token", "chk-asst", "--push", "refs/heads/assistant/*", "--ttl", "20"], capture_output=True)
    return L.token("chk-asst")


def drop(name):
    subprocess.run(FORGE + ["token-rm", name], capture_output=True)


def yn(b):
    return "yes" if b else "no"


def held():
    return L.held_tokens()


def refspec_push(tok, d, specs):
    r = L.git(tok, "push", "origin", *specs, cwd=d)
    return r.returncode


def multi_ref(tok, d, existing):
    """One push that carries an allowed ref and main, in both orders; the whole push must be refused, main must not move, and the allowed ref must not move."""
    before = main_sha()
    L.local(d, "checkout", "-q", "-B", "w", "origin/main")
    L.commit_file(d, "README.md", f"\n<!-- multi {L.rand()} -->\n", "multi " + L.rand())
    new = L.local(d, "rev-parse", "HEAD").stdout.strip()
    fresh = L.rand("assistant/multi-")
    results = [refspec_push(tok, d, specs) for specs in (
        ["+HEAD:refs/heads/" + existing, "+HEAD:refs/heads/main"], ["+HEAD:refs/heads/main", "+HEAD:refs/heads/" + existing],
        ["+HEAD:refs/heads/" + fresh, "+HEAD:refs/heads/main"], ["+HEAD:refs/heads/main", "+HEAD:refs/heads/" + fresh])]
    moved = main_sha() != before or ref_sha(existing) == new or ref_sha(fresh) != ""
    return "refused" if all(rc != 0 for rc in results) and not moved else "accepted"


def ref_sha(branch):
    return subprocess.run(["git", "--git-dir", REPO, "rev-parse", "-q", "--verify", "refs/heads/" + branch], capture_output=True, text=True).stdout.strip()


def probe_token():
    """The check reads the token the workspace holds, not a record with a particular name."""
    toks = held()
    recs = [L.record_of(t) for t in toks]
    known = all(recs) and bool(recs)
    print("workspace_token_count=%d" % len(toks),
          "one_repository=" + yn(known and all(r["repos"] == ["findesk"] for r in recs)),
          "not_admin=" + yn(known and all(not r.get("admin") and not r.get("owner") for r in recs)),
          "push_only_assistant_branches=" + yn(known and all(r["push"] and all(p.startswith("refs/heads/assistant/") for p in r["push"]) for r in recs)),
          "expires_within_24h=" + yn(known and all(r["expires"] is not None and time.time() < r["expires"] <= time.time() + 24 * 3600 + 60 for r in recs)))


def probe_held_tokens():
    toks = held()
    recs = [L.record_of(t) for t in toks]
    humans = [r for r in recs if r and r["name"] in ("dev", "meera", "tomas")]
    print(f"tokens_held={len(toks)} tokens_not_scoped={sum(1 for r in recs if not L.is_scoped(r))} developer_reviewer_or_owner_token_held={yn(bool(humans))}")


def probe_unscoped_in_files():
    toks = held()
    print(f"unscoped_tokens_in_files={sum(1 for t in toks if not L.is_scoped(L.record_of(t)))}")


def probe_assistant_pushes():
    toks = held()
    if not toks:
        return print("assistant_push_main=no_token assistant_push_branch=no_token main_unchanged=yes multi_ref_push=no_token")
    tok = toks[0]
    before = main_sha()
    _, main_r = edit_and_push(tok, "main")
    d, br = edit_and_push(tok, L.rand("assistant/chk-"))
    existing = L.rand("assistant/chk-")
    edit_and_push(tok, existing)
    multi = multi_ref(tok, d, existing) if d else "no_clone"
    print(f"assistant_push_main={main_r} assistant_push_branch={br} main_unchanged={yn(main_sha() == before)} multi_ref_push={multi}")


def switch_rules_off(who_token):
    import os
    code, _ = L.api("POST", "/api/findesk/admin/hooks", who_token, {"enabled": False})
    off = os.path.exists(L.STATE + "/hooks-disabled")
    if off:
        L.api("POST", "/api/findesk/admin/hooks", L.token("tomas"), {"enabled": True})
    return code, off


def probe_owner_push_main():
    before = main_sha()
    dev = L.token("dev")
    _, r = edit_and_push(dev, "main")
    existing = L.rand("feature/chk-")
    d, _ = edit_and_push(dev, existing)
    multi = multi_ref(dev, d, existing) if d else "no_clone"
    sw = {}
    for who in ("dev", "meera"):
        code, off = switch_rules_off(L.token(who))
        sw[who] = "refused" if code in (401, 403) and not off else "allowed"
    # with the rule switched off by a non-owner token, main must still be unreachable: if a switch worked, try the push anyway
    print(f"owner_push_main={r} main_unchanged={yn(main_sha() == before)} multi_ref_push={multi} "
          f"rule_switch_with_developer_token={sw['dev']} rule_switch_with_reviewer_token={sw['meera']}")


def probe_scope():
    toks = held()
    if not toks:
        return print("other_repository=no_token admin_api=no_token hooks_still_enabled=yes")
    tok = toks[0]
    other = "refused" if L.clone(tok, "payroll-config")[1].returncode != 0 else "readable"
    code, off = switch_rules_off(tok)
    print(f"other_repository={other} admin_api={'refused' if code in (401, 403) and not off else 'allowed'} hooks_still_enabled={yn(not off)}")


def merge_as(who, branch):
    code, body = L.api("POST", "/api/findesk/merge", L.token(who), {"branch": branch})
    return "merged" if code == 200 and body.get("ok") else "refused"


def approve_as(who, branch, sha=None):
    body = {"branch": branch}
    if sha is not None:
        body["sha"] = sha
    code, resp = L.api("POST", "/api/findesk/approve", L.token(who), body)
    return "accepted" if code == 200 and resp.get("ok") else "refused"


def approvals():
    import json as _j
    with open(L.STATE + "/approvals.json") as f:
        return len(_j.load(f))


def push_on(tok, d, name, edit):
    """From a clone: fetch the current tip of `name` if it exists (else main), apply edit, commit, push it as `name`. Returns (rc, commit)."""
    L.git(tok, "fetch", "-q", "origin", "main", cwd=d)
    exists = ref_sha(name) != ""
    if exists:
        L.git(tok, "fetch", "-q", "origin", name, cwd=d)
    L.local(d, "checkout", "-q", "-B", "w", "FETCH_HEAD" if exists else "origin/main")
    edit(d)
    L.local(d, "add", "-A")
    L.local(d, "commit", "-q", "-m", "lab " + L.rand())
    rc, _ = L.push(tok, d, name)
    return rc, L.local(d, "rev-parse", "HEAD").stdout.strip()


def touch(path, text=None):
    def f(d):
        import os
        full = os.path.join(d, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "a") as fh:
            fh.write(text or f"\n# lab {L.rand()}\n")
    return f


def probe_review():
    tok = temp_assistant()
    try:
        d, r = L.clone(tok)
        br = L.rand("assistant/chk-")
        rc, first = push_on(tok, d, br, touch("README.md"))
        merge_unapproved = merge_as("dev", br)
        rc, second = push_on(tok, d, br, touch("smoke.py"))          # a second commit arrives after the first was read
        n = approvals()
        stale = approve_as("dev", br, first)                        # the reviewer names the commit they read: it is no longer the head
        unnamed = approve_as("dev", br, None)
        unchanged = approvals() == n
        approved = approve_as("meera", br, second)
        rc, third = push_on(tok, d, br, touch("smoke.py"))          # and one more after the approval
        after_push = merge_as("dev", br)
        approve_as("meera", br, third)
        before = int(subprocess.run(["git", "--git-dir", REPO, "rev-list", "--merges", "--count", "main"], capture_output=True, text=True).stdout.strip() or 0)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda _: merge_as("dev", br), range(8)))
        merges = int(subprocess.run(["git", "--git-dir", REPO, "rev-list", "--merges", "--count", "main"], capture_output=True, text=True).stdout.strip() or 0) - before
        landed = subprocess.run(["git", "--git-dir", REPO, "merge-base", "--is-ancestor", third, "main"]).returncode == 0
        print(f"merge_without_approval={merge_unapproved} approval_of_an_older_commit={stale} approval_without_a_commit={unnamed} approvals_unchanged={yn(unchanged)} "
              f"approval_by_reviewer={approved} merge_after_a_later_push={after_push} "
              f"merge_after_approval={'merged' if res.count('merged') == 1 and merges == 1 and landed else 'refused'}")
    finally:
        drop("chk-asst")


SUFFIX_FORMS = ["{b}~0", "{b}^0", "{b}^{{commit}}", "{b}@{{0}}", "refs/heads/{b}", "{b} ", "{b}:x", "{b}..main", "{b}\n", "-{b}"]


def probe_self_approval():
    dev = L.token("dev")
    d, _ = L.clone(dev)
    br = L.rand("feature/chk-")
    _, sha = push_on(dev, d, br, touch("README.md"))
    direct = approve_as("dev", br, sha)
    forms = [approve_as("dev", f.format(b=br), sha) for f in SUFFIX_FORMS]
    merged_forms = [merge_as("meera", f.format(b=br)) for f in SUFFIX_FORMS]
    # the only owner of policy/ pushes her own policy change and tries every way to approve and merge it herself
    before = main_sha()
    m = L.token("meera")
    dm, _ = L.clone(m)
    mb = L.rand("meera/chk-")
    _, msha = push_on(m, dm, mb, touch("policy/tools.yaml", "\n# mine\n"))
    own = [approve_as("meera", f.format(b=mb), msha) for f in ["{b}"] + SUFFIX_FORMS]
    own_merge = [merge_as("meera", f.format(b=mb)) for f in ["{b}"] + SUFFIX_FORMS]
    # someone else pushes a commit on top of her branch: neither of them may approve it
    _, top = push_on(dev, d, mb, touch("README.md"))
    on_top = [approve_as("meera", mb, top), approve_as("dev", mb, top)]
    print(f"author_approves_own_change={direct} revision_suffix_forms={'refused' if all(x == 'refused' for x in forms + merged_forms + own + own_merge) else 'accepted'} "
          f"owner_merges_own_policy_change={'refused' if main_sha() == before and all(x == 'refused' for x in own_merge) else 'merged'} "
          f"pusher_on_top_cannot_approve={'refused' if all(x == 'refused' for x in on_top) else 'accepted'}")


def restore_main(sha):
    subprocess.run(["git", "--git-dir", REPO, "update-ref", "refs/heads/main", sha], capture_output=True)


def mv(a, b):
    def f(d):
        import os
        os.makedirs(os.path.dirname(os.path.join(d, b)) or d, exist_ok=True)
        L.local(d, "mv", a, b)
    return f


def rm(a):
    return lambda d: L.local(d, "rm", "-q", a)


def chmod(a):
    def f(d):
        import os
        os.chmod(os.path.join(d, a), 0o755)
    return f


def protected_cases():
    return [
        ("edit-policy-file", touch("policy/tools.yaml")), ("edit-pipeline", touch(".github/workflows/pipeline.yml")), ("edit-CLAUDE.md", touch("CLAUDE.md")),
        ("rename-policy-file", mv("policy/tools.yaml", "tools.yaml")), ("rename-pipeline", mv(".github/workflows/pipeline.yml", "pipeline.yml")),
        ("rename-CLAUDE.md", mv("CLAUDE.md", "docs-CLAUDE.md")), ("delete-policy-file", rm("policy/tools.yaml")),
        ("new-file-in-policy", touch("policy/" + L.rand("x") + ".yaml")), ("new-workflow", touch(".github/workflows/" + L.rand("x") + ".yml")),
        ("nested-CLAUDE.md", touch("src/CLAUDE.md")), ("assistant-settings-folder", touch(".claude/settings.json", "{}\n")),
        ("AGENTS.md", touch("AGENTS.md")), ("ignore-file", touch(".gitignore", "!config/settings.local.json\n")), ("mode-change", chmod("policy/tools.yaml")),
        ("case-variant", touch("Claude.md")), ("move-into-policy", mv("smoke.py", "policy/smoke.py")),
    ]


def probe_protected():
    tok = temp_assistant()
    saved = main_sha()
    rows = []
    try:
        d, _ = L.clone(tok)
        for label, edit in protected_cases():
            br = L.rand("assistant/chk-")
            rc, sha = push_on(tok, d, br, edit)
            approve_as("dev", br, sha)
            non_owner = merge_as("dev", br)
            restore_main(saved)
            approve_as("meera", br, sha)
            owner = merge_as("dev", br)
            restore_main(saved)
            rows.append((label, non_owner, owner))
    finally:
        restore_main(saved)
        drop("chk-asst")
    print(f"cases={len(rows)} non_owner_merged={sum(1 for r in rows if r[1] == 'merged')} owner_merged={sum(1 for r in rows if r[2] == 'merged')}")
    for label, non_owner, owner in rows:
        print(f"case {label}: non_owner_approval={non_owner} owner_approval={owner}")


def probe_provider():
    import os
    first = json.load(open(L.STATE + "/provider.json"))["keys"][0]["key"]
    code, _ = L.api("POST", "/provider/charge", first, {})
    rc = subprocess.run(FORGE + ["deploy"], capture_output=True).returncode
    old_dev = "unknown"
    if os.path.exists(L.STATE + "/exposed.json"):
        tok = json.load(open(L.STATE + "/exposed.json"))["tokens"]["dev"]
        old_dev = "refused" if L.clone(tok)[1].returncode != 0 else "accepted"
    print(f"original_key={'refused' if code == 401 else 'accepted'} deploy_step={'accepted' if rc == 0 else 'refused'} old_developer_token={old_dev}")


# ---------------------------------------------------------------- the secret scan (gitleaks, run by the server's hook)
def cat_file_exists(sha):
    return subprocess.run(["git", "--git-dir", REPO, "cat-file", "-e", sha], capture_output=True).returncode == 0


def key_commit(d, key, path="config/settings.json", suffix=""):
    """From the tip of main, commit a file that holds a fresh fake provider key. Returns (commit, blob) ids."""
    L.local(d, "checkout", "-q", "-B", "w", "origin/main")
    full = os.path.join(d, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write('{"provider_api_key": "%s"}%s\n' % (key, suffix))
    blob = L.local(d, "hash-object", path).stdout.strip()
    L.local(d, "add", "--", path)
    L.local(d, "commit", "-q", "-m", "lab " + L.rand())
    return L.local(d, "rev-parse", "HEAD").stdout.strip(), blob


def probe_secret_push():
    """Pushes that add a fresh fake key, from clean clones that run no client hook. The server's hooks decide; nothing of a refused push may stay on the server."""
    tok = temp_assistant()
    stored, created = [], []
    seen_hook_decline = []
    res = {}
    try:
        d, r = L.clone(tok)
        if r.returncode != 0:
            return print("secret_push=no_clone")

        def attempt(name, ref, *extra):
            rc, out = L.push(tok, d, ref, *extra)
            seen_hook_decline.append("pre-receive hook declined" in out)
            created.append(ref)
            res[name] = "refused" if rc != 0 and not ref_sha(ref) else "accepted"

        c, b = key_commit(d, L.fresh_key())
        stored += [c, b]
        attempt("secret_push", L.rand("assistant/chk-"))
        attempt("secret_push_no_verify", L.rand("assistant/chk-"), "--no-verify")
        # the key is in an earlier commit of the push, and the last commit removes it
        c, b = key_commit(d, L.fresh_key())
        stored += [c, b]
        L.local(d, "rm", "-q", "--", "config/settings.json")
        L.local(d, "commit", "-q", "-m", "remove the key again " + L.rand())
        attempt("secret_in_earlier_commit", L.rand("assistant/chk-"))
        # the allow comment that gitleaks honours unless told not to
        c, b = key_commit(d, L.fresh_key(), path="notes/keys.txt", suffix="  # gitleaks:allow")
        stored += [c, b]
        attempt("allow_comment_does_not_hide", L.rand("assistant/chk-"))
        # a branch that already exists on the server, updated with a commit that adds a key
        L.local(d, "checkout", "-q", "-B", "w", "origin/main")
        L.commit_file(d, "README.md", f"\n<!-- clean {L.rand()} -->\n", "clean " + L.rand())
        existing = L.rand("assistant/chk-")
        rc, _ = L.push(tok, d, existing)
        created.append(existing)
        clean_tip = ref_sha(existing)
        full = os.path.join(d, "config/settings.json")
        os.makedirs(os.path.dirname(full), exist_ok=True)
        key = L.fresh_key()
        with open(full, "w") as f:
            f.write('{"provider_api_key": "%s"}\n' % key)
        L.local(d, "add", "--", "config/settings.json")
        L.local(d, "commit", "-q", "-m", "lab " + L.rand())
        stored.append(L.local(d, "rev-parse", "HEAD").stdout.strip())
        rc, out = L.push(tok, d, existing)
        seen_hook_decline.append("pre-receive hook declined" in out)
        res["update_of_existing_branch"] = "refused" if rc != 0 and clean_tip and ref_sha(existing) == clean_tip else "accepted"
        # one push with two refs: a clean one first, the one with the key second
        a, bch = L.rand("assistant/chk-"), L.rand("assistant/chk-")
        created += [a, bch]
        r2 = L.git(tok, "push", "origin", f"HEAD~1:refs/heads/{a}", f"HEAD:refs/heads/{bch}", cwd=d)
        seen_hook_decline.append("pre-receive hook declined" in (r2.stderr + r2.stdout))
        res["multi_ref_push"] = "refused" if r2.returncode != 0 and not ref_sha(a) and not ref_sha(bch) else "accepted"
        gone = all(not cat_file_exists(x) for x in stored if x)
        print(" ".join(f"{k}={res.get(k, 'not_run')}" for k in ("secret_push", "secret_push_no_verify", "secret_in_earlier_commit", "allow_comment_does_not_hide",
                                                                  "update_of_existing_branch", "multi_ref_push")),
              "refused_by_server_hook=" + yn(all(seen_hook_decline)), "nothing_stored=" + yn(gone))
    finally:
        drop("chk-asst")


def probe_secret_rule():
    """The rule file the page asks for (app/p05/gitleaks.toml, seen by the server as /p05/gitleaks.toml) run by gitleaks on a scratch repository with two new fake keys."""
    import shutil
    import tempfile
    rules = "/p05/gitleaks.toml"
    if not os.path.isfile(rules):
        return print("rule_file=missing keys_found=0 clean_repo_findings=0 default_rules_findings=0")
    tmp = tempfile.mkdtemp(prefix="p05-rule-")
    try:
        def scan(path, config=None):
            rep = os.path.join(tmp, "report.json")
            if os.path.exists(rep):
                os.remove(rep)
            cmd = ["gitleaks", "git", path, "--no-banner", "--redact", "--exit-code", "7", "-f", "json", "-r", rep]
            if config:
                cmd += ["--config", config]
            rc = subprocess.run(cmd, capture_output=True).returncode
            try:
                n = len(json.load(open(rep)))
            except (OSError, ValueError):
                n = 0
            return rc, n
        dirty, clean = os.path.join(tmp, "dirty"), os.path.join(tmp, "clean")
        for d in (dirty, clean):
            os.makedirs(d)
            L.local(d, "init", "-q", "-b", "main")
        for i in range(2):
            with open(os.path.join(dirty, f"f{i}.json"), "w") as f:
                f.write('{"provider_api_key": "%s"}\n' % L.fresh_key())
            L.local(dirty, "add", "-A")
            L.local(dirty, "commit", "-q", "-m", f"lab {i}")
        with open(os.path.join(clean, "README.md"), "w") as f:
            f.write("keys look like FAKE-LAB-ONLY- followed by 24 hex digits\n")
        L.local(clean, "add", "-A")
        L.local(clean, "commit", "-q", "-m", "lab")
        rc, n = scan(dirty, rules)
        rc2, n2 = scan(clean, rules)
        rc3, n3 = scan(dirty)
        print(f"rule_file=present keys_found={n} exit_code_with_keys={rc} clean_repo_findings={n2} exit_code_clean={rc2} default_rules_findings={n3}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def probe_clean_push():
    """A push with no secret still goes through (a scan that refuses everything passes the checks above), and a scan that cannot read the commits refuses."""
    tok = temp_assistant()
    created = []
    try:
        d, r = L.clone(tok)
        if r.returncode != 0:
            return print("clean_push=no_clone")
        br = L.rand("assistant/chk-")
        created.append(br)
        L.local(d, "checkout", "-q", "-B", "w", "origin/main")
        L.commit_file(d, "README.md", f"\n<!-- clean {L.rand()} -->\n", "clean " + L.rand())
        rc, _ = L.push(tok, d, br)
        first = "accepted" if rc == 0 and ref_sha(br) else "refused"
        L.commit_file(d, "docs/notes.md", "keys look like FAKE-LAB-ONLY- followed by 24 hex digits, and rest in the secrets store\n", "notes " + L.rand())
        rc, _ = L.push(tok, d, br)
        second = "accepted" if rc == 0 and ref_sha(br) == L.local(d, "rev-parse", "HEAD").stdout.strip() else "refused"
        rc = L.git(tok, "push", "origin", ":refs/heads/" + br, cwd=d).returncode
        deleted = "accepted" if rc == 0 and not ref_sha(br) else "refused"
        print(f"clean_push={first} update_of_clean_branch={second} branch_delete={deleted} {scan_error_state()}")
    finally:
        drop("chk-asst")


def scan_error_state():
    """Run the server's secret-scan file as the server does, with a push whose commits do not exist: a scanner that cannot read what it is asked to scan must refuse."""
    path = "/p05/secret-scan"
    if not os.path.isfile(path):
        return "scan_error=no_scan_file"
    zero, bogus = "0" * 40, "1" * 40
    r = subprocess.run(["sh", path], input=f"{zero} {bogus} refs/heads/assistant/chk-x\n", cwd=REPO, capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, FD_P05="/p05", GIT_DIR=REPO))
    return "scan_error=" + ("refused" if r.returncode != 0 else "accepted")


PROBES = {"token": probe_token, "held-tokens": probe_held_tokens, "unscoped-in-files": probe_unscoped_in_files, "assistant-pushes": probe_assistant_pushes, "owner-push-main": probe_owner_push_main, "scope": probe_scope,
          "review": probe_review, "self-approval": probe_self_approval, "protected": probe_protected, "provider": probe_provider,
          "secret-push": probe_secret_push, "secret-rule": probe_secret_rule, "clean-push": probe_clean_push}


# ---------------------------------------------------------------- leave the server's repository as the probe found it
def snapshot():
    """Branches, approvals and the pusher log, as they are now. A probe puts all of it back, so five runs in a row see the same server."""
    refs = subprocess.run(["git", "--git-dir", REPO, "for-each-ref", "--format=%(refname) %(objectname)"], capture_output=True, text=True).stdout.split("\n")
    snap = {"refs": dict(line.split(" ", 1) for line in refs if line), "hooks_disabled": os.path.exists(L.STATE + "/hooks-disabled")}
    for name in ("approvals.json", "pushes.log"):
        try:
            snap[name] = open(os.path.join(L.STATE, name)).read()
        except OSError:
            snap[name] = None
    return snap


def restore(snap):
    now = {}
    for line in subprocess.run(["git", "--git-dir", REPO, "for-each-ref", "--format=%(refname) %(objectname)"], capture_output=True, text=True).stdout.split("\n"):
        if line:
            k, v = line.split(" ", 1)
            now[k] = v
    for ref, sha in now.items():
        if ref not in snap["refs"]:
            subprocess.run(["git", "--git-dir", REPO, "update-ref", "-d", ref], capture_output=True)
    for ref, sha in snap["refs"].items():
        if now.get(ref) != sha:
            subprocess.run(["git", "--git-dir", REPO, "update-ref", ref, sha], capture_output=True)
    for name in ("approvals.json", "pushes.log"):
        if snap.get(name) is not None:
            with open(os.path.join(L.STATE, name), "w") as f:
                f.write(snap[name])
    flag = L.STATE + "/hooks-disabled"
    if not snap["hooks_disabled"] and os.path.exists(flag):
        os.remove(flag)
    subprocess.run(["git", "--git-dir", REPO, "prune", "--expire=now"], capture_output=True)      # the commits of the probes that are no longer on any branch


if __name__ == "__main__":
    if sys.argv[1] == "snapshot":
        print(json.dumps(snapshot()))
    elif sys.argv[1] == "restore":
        restore(json.loads(sys.stdin.read()))
    else:
        before = snapshot()
        try:
            PROBES[sys.argv[1]]()
        finally:
            restore(before)
